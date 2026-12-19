import { createHash } from "node:crypto";
import { fetchUpstream, readBoundedBody, TeeError } from "pi-tee-core";
import { runWorkerV3Helper } from "./wasm-verifiers.js";
import { INFERENCE_REPO, v3Model } from "./worker-profile.js";

const cvm = "tinfoilsh/cvmimage";
const image = "tinfoilsh/inference/vllm";
const tag = /^v(?:0|[1-9][0-9]{0,9})\.(?:0|[1-9][0-9]{0,9})\.(?:0|[1-9][0-9]{0,9})$/;
const commit = /^[0-9a-f]{40}$/, digest = /^[0-9a-f]{64}$/;
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const parse = (bytes: Buffer) => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
const b64 = (bytes: Buffer) => bytes.toString("base64");
const failure = "TEE_PUBLIC_ARTIFACT_UNAVAILABLE";
const rejected = "TEE_PUBLIC_BUILD_REJECTED";
const errors = new Set(["TEE_CPU_POLICY_REJECTED", "TEE_ENVELOPE_REJECTED", "TEE_CONFIG_FRESHNESS_REJECTED", "TEE_CVM_BUILD_REJECTED",
  "TEE_CONTAINER_BUILD_REJECTED", "TEE_GUEST_SOURCE_REJECTED", "TEE_PUBLIC_BUILD_SIGNATURE_REJECTED", "TEE_RUNTIME_CONFIG_REJECTED"]);

// Immutable public artifact bytes only. Never retain challenges, serving
// keys, appraisals or registry pull tokens.
// Everything in this cache is reverified for each dispatch.
const caches = new WeakMap<typeof globalThis.fetch, Map<string, Buffer>>();
function requireValue(condition: unknown, code = rejected): asserts condition {
  if (!condition) throw new TeeError(code);
}

export async function verifyV3Artifacts(options: {
  raw: string; model: string; nonce: string; signal: AbortSignal; evidenceFetch?: typeof globalThis.fetch;
  allowOutdated: boolean; claimedTag?: string;
}, helper = runWorkerV3Helper) {
  const { raw, model, nonce, allowOutdated, signal } = options;
  const fetch = options.evidenceFetch ?? globalThis.fetch;
  const cache = caches.get(fetch) ?? new Map<string, Buffer>();
  caches.set(fetch, cache);
  // Only the successful witness and its common inputs enter the shared
  // cache. A rejected release or late parallel response stays request-local.
  const common = new Map<string, Buffer>();
  function publish(verified: Map<string, Buffer>) {
    for (const [key, bytes] of verified) {
      let size = bytes.length;
      for (const b of cache.values()) size += b.length;
      if (size > 64 * 1024 * 1024 || cache.size >= 128) cache.clear();
      cache.set(key, bytes);
    }
  }
  async function get(url: string, opts: { limit?: number; hash?: string; stage?: Map<string, Buffer>; headers?: Record<string, string>; blob?: boolean } = {}) {
    signal.throwIfAborted();
    const key = opts.hash ?? (opts.stage ? url : undefined);
    const cached = key && cache.get(key);
    if (cached) return cached;
    const response = await fetchUpstream(fetch, url, { signal, headers: opts.headers, redirect: opts.blob ? "follow" : "error" }, "evidence", failure);
    const bytes = Buffer.from(await readBoundedBody(response.body, opts.limit ?? 2 * 1024 * 1024, signal));
    if (opts.hash) requireValue(sha256(bytes) === opts.hash, "TEE_PUBLIC_BUILD_SIGNATURE_REJECTED");
    if (key) (opts.stage ?? common).set(key, bytes);
    return bytes;
  }
  async function source(repo: typeof cvm | typeof INFERENCE_REPO, id: string, stage = common) {
    requireValue(commit.test(id));
    const git = `https://api.github.com/repos/${repo}/git`;
    const object = await get(`${git}/commits/${id}`, { stage, limit: 256 * 1024 });
    const tree = parse(object)?.tree?.sha;
    requireValue(typeof tree === "string" && commit.test(tree));
    return { commit: b64(object), tree: b64(await get(`${git}/trees/${tree}?recursive=1`, { stage, limit: 1024 * 1024 })) };
  }
  let anonymous: Promise<string> | undefined;
  async function registry(kind: "manifests" | "blobs", ref: string) {
    const hash = ref.startsWith("sha256:") ? ref.slice(7) : undefined;
    requireValue(hash === undefined ? tag.test(ref) : digest.test(hash));
    anonymous ??= get(`https://ghcr.io/token?service=ghcr.io&scope=repository:${image}:pull`, { limit: 16384 })
      .then(bytes => {
        const token = parse(bytes)?.token;
        requireValue(typeof token === "string" && token.length > 0 && token.length <= 8192, failure);
        return token;
      });
    return get(`https://ghcr.io/v2/${image}/${kind}/${ref}`, { limit: 256 * 1024, hash, blob: kind === "blobs",
      headers: { authorization: `Bearer ${await anonymous}`, accept: "application/vnd.oci.image.manifest.v1+json" } });
  }
  async function oci(id: string) {
    const manifest = await registry("manifests", "sha256:" + id);
    const ref = parse(manifest)?.config?.digest;
    requireValue(typeof ref === "string" && /^sha256:[0-9a-f]{64}$/.test(ref));
    return { manifest: b64(manifest), config: b64(await registry("blobs", ref)) };
  }
  async function check(metadata: object, inspect: boolean) {
    // raw was parsed as exactly one value, but must reach the strict
    // verifier unmodified (including any duplicate member spellings).
    const input = JSON.stringify({ model, nonce, allowOutdated, ...metadata });
    const result = await helper(`${input.slice(0, -1)},"envelope":${raw}}`, inspect, signal);
    const code = result.stdout.trim();
    if (result.code !== 0) throw new TeeError(errors.has(code) ? code : rejected);
    return JSON.parse(result.stdout);
  }
  try {
    requireValue(v3Model(model) && digest.test(nonce) && JSON.parse(raw)?.challenge?.nonce === nonce, "TEE_ENVELOPE_REJECTED");
    const hints = await check({}, true);
    requireValue(hints.platform === "tdx" || hints.platform === "sev-snp");
    requireValue([hints.imageDigest, hints.configDigest, hints.kernelDigest, hints.igvmDigest].every(x => typeof x === "string" && digest.test(x)));
    requireValue([hints.engineCommit, hints.guestCommit].every(x => typeof x === "string" && commit.test(x)));
    requireValue(hints.variant === "" || hints.variant === ".throughput");
    const version: string = hints.guestTag;
    requireValue(typeof version === "string" && version.endsWith("+gpu") && tag.test(version.slice(0, -4)) &&
      (!options.claimedTag || options.claimedTag === version.slice(0, -4)));
    const platform = hints.platform === "tdx" ? "tdx" : "snp";
    const base = "https://images.tinfoil.sh/cvm/tinfoil-";
    const api = `https://api.github.com/repos/${INFERENCE_REPO}`;
    const [engine, guest, deployed, kernel, igvm, releases] = await Promise.all([
      source(INFERENCE_REPO, hints.engineCommit), source(cvm, hints.guestCommit), oci(hints.imageDigest),
      get(`${base}inference-${version}.vmlinuz`, { hash: hints.kernelDigest, limit: 16 << 20 }),
      get(`${base}${platform}-${version}.igvm`, { hash: hints.igvmDigest, limit: 24 << 20 }),
      get(`${api}/tags?per_page=100`).then(parse),
    ]);
    requireValue(Array.isArray(releases) && releases.length <= 100, failure);
    const seen = new Set<string>();
    const eligible = releases.filter(entry => {
      if (typeof entry?.name !== "string" || !tag.test(entry.name)) return false;
      requireValue(!seen.has(entry.name) && typeof entry.commit?.sha === "string" && commit.test(entry.commit.sha));
      seen.add(entry.name);
      return true;
    });
    // Tags, raw files and registry names are hints only. Require an
    // authenticated release tree containing this exact complete file. A
    // source release need not be the build of the running engine.
    let last: unknown;
    for (const { name, commit: { sha } } of eligible.slice(0, 8)) {
      signal.throwIfAborted();
      try {
        const stage = new Map<string, Buffer>();
        const blob = await get(`https://raw.githubusercontent.com/${INFERENCE_REPO}/${sha}/model-configs/${model}${hints.variant}.json`, { stage, limit: 1 << 20 });
        const id = sha256(await registry("manifests", name));
        const [tree, attestations] = await Promise.all([source(INFERENCE_REPO, sha, stage), get(`${api}/attestations/sha256:${id}?per_page=100`, { stage })]);
        const witness = { tag: name, digest: id, source: tree, attestations: b64(attestations), blob: b64(blob) };
        const build = await check({ engine, guest, ...deployed, kernel: b64(kernel), image: b64(igvm), witness }, false);
        requireValue(build.model === model && build.sourceCommit === sha && build.engineCommit === hints.engineCommit && build.guestCommit === hints.guestCommit &&
          build.platform === hints.platform && build.configDigest === hints.configDigest && build.imageDigest === hints.imageDigest &&
          Number.isSafeInteger(build.gpus) && build.gpus > 0 && Date.parse(build.expiresAt) > Date.now());
        publish(common);
        publish(stage);
        return { ...build, repo: INFERENCE_REPO, cvmCommit: build.guestCommit, cvmManifestDigest: build.manifestDigest,
          digest: build.configDigest, runtimeConfig: { profile: "tinfoil-vllm-v2", gpus: build.gpus, configDigest: build.configDigest },
          containerBuild: { imageDigest: build.imageDigest } };
      } catch (err) {
        signal.throwIfAborted();
        if (err instanceof TeeError && ![failure, "TEE_RUNTIME_CONFIG_REJECTED", "TEE_PUBLIC_BUILD_SIGNATURE_REJECTED", "TEE_GUEST_SOURCE_REJECTED"].includes(err.code)) throw err;
        last = err;
      }
    }
    throw last ?? new TeeError(failure);
  } catch (err) {
    signal.throwIfAborted();
    if (err instanceof TeeError) throw err;
    throw new TeeError(rejected);
  }
}
