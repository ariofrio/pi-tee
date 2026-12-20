import { createHash } from "node:crypto";
import { fetchUpstream, readBoundedBody, TeeError } from "pi-tee-core";
import { ProofStore, RestBackoff, proofDirectory, type Source, type Witness } from "./v3-cache.js";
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
type Memory = { artifacts: Map<string, Buffer>; proofs: Map<string, Buffer> };
const caches = new WeakMap<typeof globalThis.fetch, Memory>();
const injectedCaches = new WeakMap<typeof globalThis.fetch, Memory>();
function encoded(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && Buffer.from(value, "base64").toString("base64") === value;
}

function cachedSource(value: any): Source | undefined {
  if (encoded(value?.commit) && encoded(value.tree)) return { commit: value.commit, tree: value.tree };
}

function cachedWitness(value: any): Witness | undefined {
  const source = cachedSource(value?.source);
  if (!source || typeof value.tag !== "string" || !tag.test(value.tag) || typeof value.digest !== "string" ||
      !digest.test(value.digest) || !encoded(value.attestations) || !encoded(value.blob)) return;
  return { tag: value.tag, digest: value.digest, source, attestations: value.attestations, blob: value.blob };
}

// Negative filter only. The inspected profile requires one fixed image.
// Never authorize, cache or build a URL from an unverified source field.
function differentImage(blob: Buffer, expected: string): boolean {
  try {
    const containers = parse(blob)?.containers;
    if (!Array.isArray(containers) || containers.length !== 1) return false;
    const ref = containers[0]?.image;
    return typeof ref === "string" && ref !== `ghcr.io/${image}@sha256:${expected}`;
  } catch { return false; }
}

function requireValue(condition: unknown, code = rejected): asserts condition {
  if (!condition) throw new TeeError(code);
}

export async function verifyV3Artifacts(options: {
  raw: string; model: string; nonce: string; signal: AbortSignal; evidenceFetch?: typeof globalThis.fetch;
  allowOutdated: boolean; claimedTag?: string; checkTime?: () => void;
  /** Isolated test delivery never uses the default cache. */
  persistentCacheDir?: string;
}, helper = runWorkerV3Helper) {
  const { raw, model, nonce, allowOutdated, signal } = options;
  const fetch = options.evidenceFetch ?? globalThis.fetch;
  const injected = !!options.evidenceFetch || helper !== runWorkerV3Helper;
  const memory = injected ? injectedCaches : caches;
  const scoped = !options.persistentCacheDir && memory.get(fetch);
  const { artifacts: cache, proofs } = scoped || { artifacts: new Map<string, Buffer>(), proofs: new Map<string, Buffer>() };
  if (!options.persistentCacheDir && !scoped) memory.set(fetch, { artifacts: cache, proofs });
  let store: ProofStore;
  // A cooldown lookup can itself consume the remaining time. Check at the
  // actual network boundary, without changing the cache identity.
  const deliver: typeof fetch = (input, init) => {
    options.checkTime?.();
    return fetch(input, init);
  };
  const rest: typeof fetch = (input, init) => store.github(deliver, input, init);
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
  async function get(url: string, opts: { limit?: number; hash?: string; headers?: Record<string, string>; blob?: boolean } = {}) {
    signal.throwIfAborted();
    const key = opts.hash;
    const cached = key && cache.get(key);
    if (cached) return cached;
    const delivery = url.startsWith("https://api.github.com/") ? rest : deliver;
    const response = await fetchUpstream(delivery, url, { signal, headers: opts.headers, redirect: opts.blob ? "follow" : "error" }, "evidence", failure);
    const bytes = Buffer.from(await readBoundedBody(response.body, opts.limit ?? 2 * 1024 * 1024, signal));
    if (opts.hash) requireValue(sha256(bytes) === opts.hash, "TEE_PUBLIC_BUILD_SIGNATURE_REJECTED");
    if (key) common.set(key, bytes);
    return bytes;
  }
  async function source(repo: typeof cvm | typeof INFERENCE_REPO, id: string) {
    requireValue(commit.test(id));
    const git = `https://api.github.com/repos/${repo}/git`;
    const object = await get(`${git}/commits/${id}`, { limit: 256 * 1024 });
    const tree = parse(object)?.tree?.sha;
    requireValue(typeof tree === "string" && commit.test(tree));
    return { commit: b64(object), tree: b64(await get(`${git}/trees/${tree}?recursive=1`, { limit: 1024 * 1024 })) };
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
    options.checkTime?.();
    const result = await helper(`${input.slice(0, -1)},"envelope":${raw}}`, inspect, signal);
    options.checkTime?.();
    if (result.code !== 0 && result.code !== 1) throw new TeeError("TEE_VERIFIER_PROCESS_REJECTED");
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
    store = new ProofStore(await proofDirectory(injected, options.persistentCacheDir), proofs, signal);
    const selector = [model, hints.variant, hints.configDigest].join(":");
    const [deployed, kernel, igvm] = await Promise.all([
      oci(hints.imageDigest),
      get(`${base}inference-${version}.vmlinuz`, { hash: hints.kernelDigest, limit: 16 << 20 }),
      get(`${base}${platform}-${version}.igvm`, { hash: hints.igvmDigest, limit: 24 << 20 }),
    ]);
    const launch = { kernel: b64(kernel), image: b64(igvm) };
    // Serialize REST misses so a quota response stops this search immediately.
    // Never derive a network location from a disk record.
    const [oldEngine, oldGuest, hint] = await Promise.all([
      store.get("engine", hints.engineCommit).then(cachedSource),
      store.get("guest", hints.guestCommit).then(cachedSource),
      store.get("witness", selector).then(cachedWitness),
    ]);
    let engine = oldEngine ?? await source(INFERENCE_REPO, hints.engineCommit);
    let guest = oldGuest ?? await source(cvm, hints.guestCommit);
    let usingSources = !!oldEngine || !!oldGuest;
    // A cached witness supplies the proof itself, not a ref to resolve.
    // The helper authenticates the commit via its release signature and
    // exact source tree. For discovery also require agreement with the list.
    async function verify(witness: Witness, sha?: string) {
      signal.throwIfAborted();
      const build = await check({ engine, guest, ...deployed, ...launch, witness }, false);
      signal.throwIfAborted();
      requireValue(build.model === model && typeof build.sourceCommit === "string" && commit.test(build.sourceCommit) &&
        (sha === undefined || build.sourceCommit === sha) && build.engineCommit === hints.engineCommit && build.guestCommit === hints.guestCommit &&
        build.platform === hints.platform && build.configDigest === hints.configDigest && build.imageDigest === hints.imageDigest &&
        Number.isSafeInteger(build.gpus) && build.gpus > 0 && Date.parse(build.expiresAt) > Date.now());
      publish(common);
      await Promise.all([
        engine !== oldEngine && store.publish("engine", hints.engineCommit, engine),
        guest !== oldGuest && store.publish("guest", hints.guestCommit, guest),
        witness !== hint && store.publish("witness", selector, witness),
      ]);
      signal.throwIfAborted();
      requireValue(Date.parse(build.expiresAt) > Date.now(), "TEE_CONFIG_FRESHNESS_REJECTED");
      return { ...build, repo: INFERENCE_REPO, cvmCommit: build.guestCommit, cvmManifestDigest: build.manifestDigest,
        digest: build.configDigest, runtimeConfig: { profile: "tinfoil-vllm-v2", gpus: build.gpus, configDigest: build.configDigest },
        containerBuild: { imageDigest: build.imageDigest } };
    }
    // The helper intentionally does not distinguish which checkout failed.
    // Bypass both cached checkouts at most once; never retry freshness or CPU failure.
    async function repairSources() {
      if (oldEngine) engine = await source(INFERENCE_REPO, hints.engineCommit);
      if (oldGuest) guest = await source(cvm, hints.guestCommit);
      usingSources = false;
    }
    const retryable = ["TEE_RUNTIME_CONFIG_REJECTED", "TEE_PUBLIC_BUILD_SIGNATURE_REJECTED", "TEE_GUEST_SOURCE_REJECTED"];
    if (hint) {
      try { return await verify(hint); }
      catch (err) {
        signal.throwIfAborted();
        if (!(err instanceof TeeError) || !retryable.includes(err.code)) throw err;
        if (err.code === "TEE_GUEST_SOURCE_REJECTED" && usingSources) await repairSources();
      }
    }

    const releases = parse(await get(`${api}/tags?per_page=100`));
    requireValue(Array.isArray(releases) && releases.length <= 100, failure);
    const seen = new Set<string>();
    const eligible = releases.filter(entry => {
      if (typeof entry?.name !== "string" || !tag.test(entry.name)) return false;
      requireValue(!seen.has(entry.name) && typeof entry.commit?.sha === "string" && commit.test(entry.commit.sha));
      seen.add(entry.name);
      return true;
    });
    // A release can witness the complete config without having built its engine.
    // Keep the most informative rejection from this search, not a later
    // missing file. Never promote a stale cached hint to a final verdict.
    let last: TeeError | undefined;
    let incompatible = false;
    for (const { name, commit: { sha } } of eligible.slice(0, 8)) {
      signal.throwIfAborted();
      try {
        const blob = await get(`https://raw.githubusercontent.com/${INFERENCE_REPO}/${sha}/model-configs/${model}${hints.variant}.json`, { limit: 1 << 20 });
        if (differentImage(blob, hints.imageDigest)) {
          incompatible = true;
          continue;
        }
        const id = sha256(await registry("manifests", name));
        const tree = await source(INFERENCE_REPO, sha);
        const attestations = await get(`${api}/attestations/sha256:${id}?per_page=100`);
        const witness = { tag: name, digest: id, source: tree, attestations: b64(attestations), blob: b64(blob) };
        try { return await verify(witness, sha); }
        catch (err) {
          if (!(err instanceof TeeError) || err.code !== "TEE_GUEST_SOURCE_REJECTED" || !usingSources) throw err;
          await repairSources();
          return await verify(witness, sha);
        }
      } catch (err) {
        signal.throwIfAborted();
        if (!(err instanceof TeeError) || err instanceof RestBackoff || (!retryable.includes(err.code) && err.code !== failure) ||
            err.upstream?.status === 403 || err.upstream?.status === 429) throw err;
        if (!last || retryable.indexOf(err.code) > retryable.indexOf(last.code)) last = err;
      }
    }
    throw last ?? new TeeError(incompatible ? "TEE_CONFIG_WITNESS_UNAVAILABLE" : failure);
  } catch (err) {
    signal.throwIfAborted();
    if (err instanceof TeeError) throw err;
    throw new TeeError(rejected);
  }
}
