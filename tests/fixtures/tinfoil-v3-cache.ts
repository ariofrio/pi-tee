import { rename, symlink } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
import { verifyV3Artifacts } from "../../packages/tinfoil/src/v3-artifacts.js";
import type { runWorkerV3Helper } from "../../packages/tinfoil/src/wasm-verifiers.js";

const [directory, mode] = process.argv.slice(2);
if (mode === "no-owner") Object.defineProperty(process, "getuid", { value: undefined });
if (mode === "wrong-owner") Object.defineProperty(process, "getuid", { value: () => 500001 });
const changed = mode === "changed" || mode === "changed-warm";
const denied = mode?.endsWith("warm") || mode === "limit";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const model = "gpt-oss-120b", engineCommit = "1".repeat(40), guestCommit = "2".repeat(40);
const sourceCommit = (changed ? "4" : "3").repeat(40), tree = "5".repeat(40);
const tag = changed ? "v1.2.4" : "v1.2.3";
const config = changed ? "second" : "first";
const manifest = JSON.stringify({ config: { digest: "sha256:" + sha("config") } });
const fields = { model, engineCommit, guestCommit, platform: "tdx", imageDigest: sha(manifest), configDigest: sha(config) };
let rest = 0, listings = 0, checks = 0, inspected = 0;
const evidenceFetch: typeof fetch = async (input, init) => {
  const url = new URL(String(input)), path = url.pathname;
  if (url.origin === "https://api.github.com") {
    if (new Headers(init?.headers).has("authorization")) throw Error();
    rest++;
    if (denied) return new Response(null, { status: 403, headers: { "x-ratelimit-remaining": "0",
      "x-ratelimit-reset": String(Math.floor(Date.now() / 1000) + 600) } });
    if (mode === "last" && rest === 1) return Response.json({ tree: { sha: tree } }, { headers: { "x-ratelimit-remaining": "0" } });
    if (mode === "secondary" && path.includes("/attestations/")) return new Response(null, { status: 429, headers: { "retry-after": "60" } });
    if (path.endsWith("/tags")) {
      listings++;
      return Response.json([{ name: tag, commit: { sha: sourceCommit }, extra: "PRIVATE_TAG_PAGE" },
        ...(mode === "secondary" ? [{ name: "v1.2.1", commit: { sha: sourceCommit } }] : [])]);
    }
    if (path.includes("/git/commits/")) return Response.json({ sha: path.split("/").at(-1), tree: { sha: tree },
      parents: [], message: "public", payload: "PRIVATE_COMMIT_EXTRA", url: "PRIVATE_COMMIT_URL" });
    if (path.includes("/git/trees/")) return Response.json({ sha: tree, tree: [], truncated: false, url: "PRIVATE_TREE_URL" });
    if (path.includes("/attestations/")) return Response.json({ payload: "PRIVATE_EXTRA", attestations: [{
      bundle_url: "https://example.invalid/?sig=PRIVATE_SIGNED_URL", bundle: { mediaType: "test", dsseEnvelope: { payload: "test" } },
    }] });
  }
  if (url.origin === "https://raw.githubusercontent.com") return new Response(config);
  if (url.origin === "https://ghcr.io") {
    if (path === "/token") return Response.json({ token: "PRIVATE_TOKEN" });
    if (path.includes("/manifests/")) return new Response(manifest);
    if (path.includes("/blobs/")) return new Response("config");
  }
  if (url.origin === "https://images.tinfoil.sh") return new Response(path.endsWith(".igvm") ? "image" : "kernel");
  throw Error("unapproved origin");
};
const decode = (s: string) => JSON.parse(Buffer.from(s, "base64").toString());
const results: string[] = [];
for (let attempt = 0; attempt < (mode === "limit" ? 2 : 1); attempt++) {
  const controller = new AbortController();
  const nonce = randomBytes(32).toString("hex");
  const helper: typeof runWorkerV3Helper = async (text, inspect) => {
    const input = JSON.parse(text);
    if (input.envelope.challenge.nonce !== nonce || input.envelope.private !== "PRIVATE_WORKER") throw Error();
    if (inspect) {
      inspected++;
      return { code: 0, stdout: JSON.stringify({ ...fields, variant: "", guestTag: "v1.2.3+gpu", kernelDigest: sha("kernel"), igvmDigest: sha("image") }) };
    }
    checks++;
    if (mode === "swap" && directory) {
      await rename(directory, directory + "-old");
      await symlink(directory + "-other", directory);
    }
    if (mode === "abort") controller.abort();
    if (mode === "stale") return { code: 1, stdout: "TEE_CONFIG_FRESHNESS_REJECTED" };
    const w = input.witness;
    if (mode === "reject" || w.tag !== tag || Buffer.from(w.blob, "base64").toString() !== config ||
        decode(w.attestations).attestations[0].bundle.dsseEnvelope.payload !== "test" ||
        [[input.engine, engineCommit], [input.guest, guestCommit], [w.source, sourceCommit]].some(([s, id]) =>
          decode(s.commit).sha !== id || decode(s.tree).sha !== tree)) return { code: 1, stdout: "TEE_GUEST_SOURCE_REJECTED" };
    return { code: 0, stdout: JSON.stringify({ ...fields, gpus: 1, sourceCommit, expiresAt: new Date(Date.now() + (mode === "expired" ? -1 : 30000)).toISOString() }) };
  };
  try {
    const options = { raw: JSON.stringify({ challenge: { nonce }, private: "PRIVATE_WORKER" }), nonce, model, allowOutdated: false,
      evidenceFetch, persistentCacheDir: mode === "injected" ? undefined : directory, signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]) };
    await verifyV3Artifacts(options, helper);
    results.push("ok");
  } catch (e) { results.push((e as { code?: string }).code ?? "unknown"); }
}
console.log(JSON.stringify({ rest, listings, inspected, checks, results }));
