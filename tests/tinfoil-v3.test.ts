import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { V3_PROFILE_MODELS } from "../packages/tinfoil/src/wasm-artifacts.js";
import { discoverGatewayWorkers } from "../packages/tinfoil/src/gateway.js";
import { createTinfoilProvider } from "../packages/tinfoil/src/index.js";
import { discoverTinfoilWorkers } from "../packages/tinfoil/src/worker-discovery.js";
import { createHash } from "node:crypto";
import { verifyV3Artifacts } from "../packages/tinfoil/src/v3-artifacts.js";
import { runWorkerV3Helper } from "../packages/tinfoil/src/wasm-verifiers.js";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { appraiseWorker } from "../packages/tinfoil/src/worker-appraisal.js";

const profiles: { Models: string[] }[] = JSON.parse(readFileSync(new URL("../tools/tinfoil-v3/profiles.json", import.meta.url), "utf8"));
const models = [...new Set(profiles.flatMap(p => p.Models))];
const model = models[1]!;
const host = "worker-inf3-throughput-0.tinfoil.containers.tinfoil.dev";
test("the same reviewed chat profiles cover both routes, not shared services or arbitrary safety endpoints", async () => {
  assert.deepEqual(V3_PROFILE_MODELS, models);
  for (const id of models) {
    const entry = { project: "tinfoil-inference/" + id, repo: "", tag: "v1.2.3", hosts: [host], enclaves: { [host]: {} } };
    const signal = AbortSignal.timeout(5000);
    assert.deepEqual(await discoverGatewayWorkers(id, signal, async () => Response.json({ [id]: entry })), [host]);
    const workers = await discoverTinfoilWorkers({ model: id, repository: "tinfoilsh/inference", signal,
      fetch: async () => Response.json({ models: { [id]: entry } }) });
    assert.equal(workers[0]?.project, entry.project);
  }
  for (const route of ["direct","gateway"] as const) {
    const provider = createTinfoilProvider({ route, catalogFetch: async () => Response.json({ data: [...models, "unknown-safety", "decision-large", "websearch"].map(id => ({
      id, type: id.includes("safe") ? "safety" : "chat", tool_calling: true, endpoints: ["/v1/chat/completions"],
      context_window: 131072, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 },
    })) }) });
    await provider.initializeCatalog();
    assert.deepEqual(provider.provider.getModels().map(m => m.id), models);
  }
});

test("v3 discovery binds project, not a revision, tag or chosen publisher", async () => {
  const entry = { repo: "", project: "tinfoil-inference/" + model, tag: "v1.2.3", revision: "v1.0.0-throughput", enclaves: { [host]: {} } };
  const discover = (overrides: object) => discoverTinfoilWorkers({ model, repository: "tinfoilsh/inference",
    signal: AbortSignal.timeout(5000), fetch: async () => Response.json({ models: { [model]: { ...entry, ...overrides } } }) });
  assert.deepEqual((await discover({})).map(c => c.host), [host]);
  for (const bad of [{ project: "tinfoil-inference/gemma4-31b" }, { repo: "tinfoilsh/inference" }, { tag: "v1.2.3+wrong" },
    { enclaves: { [host + ".evil.test"]: {} } }, { enclaves: { ["user@" + host]: {} } }]) {
    await assert.rejects(discover(bad), /TEE_WORKER_DISCOVERY_UNAVAILABLE/);
  }
});

test("a failed witness never poisons a later appraisal through the same delivery cache", async () => {
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const commit = "a".repeat(40), tag = "v1.2.3", nonce = "c".repeat(64);
  const manifest = JSON.stringify({ config: { digest: "sha256:" + sha("config") } });
  const imageDigest = sha(manifest), configDigest = sha("measured");
  let source = "bad", deliveries = 0, verified = 0;
  const evidenceFetch: typeof fetch = async input => {
    const url = new URL(String(input)), path = url.pathname;
    if (url.hostname === "raw.githubusercontent.com") { deliveries++; return new Response(source); }
    if (path.includes("/git/commits/")) return Response.json({ tree: { sha: "b".repeat(40) } });
    if (path.includes("/git/trees/") || path.includes("/attestations/")) return Response.json({});
    if (path.endsWith("/tags")) return Response.json([{ name: tag, commit: { sha: commit } }]);
    if (path === "/token") return Response.json({ token: "synthetic" });
    if (path.includes("/manifests/")) return new Response(manifest);
    if (path.includes("/blobs/")) return new Response("config");
    if (path.endsWith(".vmlinuz")) return new Response("kernel");
    if (path.endsWith(".igvm")) return new Response("image");
    throw Error("unexpected delivery URL");
  };
  const helper: typeof runWorkerV3Helper = async (input, inspect) => {
    const fields = { model, engineCommit: commit, guestCommit: commit, platform: "tdx", imageDigest, configDigest };
    if (inspect) return { code: 0, stdout: JSON.stringify({ ...fields, variant: "", guestTag: tag + "+gpu", kernelDigest: sha("kernel"), igvmDigest: sha("image") }) };
    verified++;
    if (Buffer.from(JSON.parse(input).witness.blob, "base64").toString() !== "correct") return { code: 1, stdout: "TEE_RUNTIME_CONFIG_REJECTED" };
    return { code: 0, stdout: JSON.stringify({ ...fields, sourceCommit: commit, gpus: 1, expiresAt: new Date(Date.now() + 30000).toISOString() }) };
  };
  const verify = () => verifyV3Artifacts({ model, nonce, raw: JSON.stringify({ challenge: { nonce } }), signal: AbortSignal.timeout(5000),
    allowOutdated: false, evidenceFetch }, helper);
  await assert.rejects(verify(), /TEE_RUNTIME_CONFIG_REJECTED/);
  source = "correct";
  assert.equal((await verify()).model, model);
  assert.equal((await verify()).model, model);
  assert.equal(deliveries, 2);
  assert.equal(verified, 3);
});

test("incompatible source images cost no release lookups and cannot mask a matching candidate's verifier error", async () => {
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const manifest = JSON.stringify({ config: { digest: "sha256:" + sha("config") } });
  const imageDigest = sha(manifest), configDigest = sha("measured"), nonce = "f".repeat(64);
  const tags = Array.from({ length: 9 }, (_, i) => ({ name: "v1.0." + (9 - i), commit: { sha: String(i).repeat(40) } }));
  for (const [match, tail] of [[-1], [0], [7], [8], [0, 404], [0, 503], [0, 429], [0, 403], [0, "malformed"]] as const) {
    let raw = 0, rest = 0, checked = 0, releases = 0;
    const evidenceFetch: typeof fetch = async input => {
      const url = new URL(String(input)), path = url.pathname;
      if (url.hostname === "raw.githubusercontent.com") {
        const id = raw++ === match ? imageDigest : sha("another");
        if (raw === 8 && tail === "malformed") return new Response("broken");
        if (raw === 8 && typeof tail === "number") return new Response(null, { status: tail });
        return Response.json({ containers: [{ image: "ghcr.io/tinfoilsh/inference/vllm@sha256:" + id }] });
      }
      if (url.hostname === "api.github.com") rest++;
      if (path.endsWith("/tags")) return Response.json(tags);
      if (path.includes("/git/commits/")) return Response.json({ tree: { sha: "b".repeat(40) } });
      if (path.includes("/git/trees/") || path.includes("/attestations/")) return Response.json({});
      if (path === "/token") return Response.json({ token: "synthetic" });
      if (path.includes("/manifests/")) {
        if (path.includes("/manifests/v")) releases++;
        return new Response(manifest);
      }
      if (path.includes("/blobs/")) return new Response("config");
      if (path.endsWith(".vmlinuz")) return new Response("kernel");
      if (path.endsWith(".igvm")) return new Response("image");
      throw Error("unexpected URL");
    };
    const helper: typeof runWorkerV3Helper = async (text, inspect) => {
      if (inspect) return { code: 0, stdout: JSON.stringify({ model, platform: "tdx", imageDigest, configDigest, variant: "",
        engineCommit: "a".repeat(40), guestCommit: "c".repeat(40), guestTag: "v1.2.3+gpu", kernelDigest: sha("kernel"), igvmDigest: sha("image") }) };
      checked++;
      const ok = JSON.parse(text).witness.tag === tags[match]?.name;
      return { code: 1, stdout: ok ? "TEE_GUEST_SOURCE_REJECTED" : "TEE_RUNTIME_CONFIG_REJECTED" };
    };
    const possible = match >= 0 && match < 8;
    await assert.rejects(verifyV3Artifacts({ model, nonce, raw: JSON.stringify({ challenge: { nonce } }),
      signal: AbortSignal.timeout(5000), allowOutdated: false, evidenceFetch }, helper),
      tail === 429 || tail === 403 ? /TEE_PUBLIC_ARTIFACT_UNAVAILABLE/ :
        possible ? /TEE_GUEST_SOURCE_REJECTED/ : /TEE_CONFIG_WITNESS_UNAVAILABLE/);
    assert.deepEqual([raw, rest, releases, checked], tail === "malformed" ? [8, 11, 2, 2] :
      possible ? [8, 8, 1, 1] : [8, 5, 0, 0]);
  }
});

test("both v3 helper modes enforce the strict WASI input boundary", async () => {
  for (const inspect of [false, true]) {
    const result = await runWorkerV3Helper('{"model":"sample","model":"other","envelope":{"unknown":"sensitive"}}', inspect, AbortSignal.timeout(30000));
    assert.equal(result.code, 1);
    assert.equal(result.stdout.trim(), "TEE_ENVELOPE_REJECTED");
  }
});

for (const model of ["gpt-oss-120b", "inkling-2-small"]) test(`v3 dispatch and ratings reject malformed evidence or stop before discovery: ${model}`, async () => {
  const qualified = model === "inkling-2-small" && process.version === "v26.15.0" &&
    process.platform === "linux" && process.arch === "x64" && !process.versions.bun;
  const expected = qualified ? ["/catalog", "/replica-attestation"] : [];
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    calls.push(url.pathname);
    assert.equal(url.origin, "https://inference-gateway.tinfoil.sh");
    assert.equal(request.headers.has("authorization"), false);
    assert.equal(request.body, null);
    if (url.pathname === "/catalog") return Response.json({ [model]: { repo: "", project: "tinfoil-inference/" + model, hosts: [host] } });
    return Response.json({ format: "https://tinfoil.sh/predicate/attestation/v3", challenge: { nonce: url.searchParams.get("nonce") },
      collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3" },
    { headers: { "x-tinfoil-project": "tinfoil-inference/" + model, "x-tinfoil-seal": "replica-a" } });
  };
  try {
    const integration = createTinfoilProvider({ route: "gateway", catalogFetch: async () => Response.json({ data: [{
      id: model, type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"],
      context_window: 131072, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 },
    }] }) });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!,
      normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] }),
      { apiKey: "synthetic-key", maxRetries: 5 }).result();
    assert.equal(result.stopReason, "error");
    assert.deepEqual(calls, []);
    assert.match(integration.getReport().routeDecisions![0]!.reason, /TEE_V3_QUALIFICATION_PENDING/);
    const ratings = await integration.discoverRatings("synthetic-key", AbortSignal.timeout(5000));
    await assert.rejects(ratings.routes[0]!.appraise(model, "public-builds,egress=metadata", AbortSignal.timeout(30000)),
      qualified ? /TEE_ENVELOPE_REJECTED/ : /TEE_V3_QUALIFICATION_PENDING/);
    // Bad envelopes can mask internal helper failures. No second pick.
    assert.deepEqual(calls, expected);
    assert.equal(integration.getReport().publicBuildVerification, "not-established");
  } finally { globalThis.fetch = original; }
});

test("even a classic-capable model stops on v3 discovery before worker appraisal", async () => {
  const id = "glm-5-3";
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(pathname);
    assert.equal(request.headers.get("authorization"), null);
    assert.equal(request.body, null);
    const entry = { repo: "", project: "tinfoil-inference/" + id, tag: "v1.2.3", hosts: [host], enclaves: { [host]: {} } };
    return Response.json(pathname === "/catalog" ? { [id]: entry } : { models: { [id]: entry } });
  };
  try {
    const integration = createTinfoilProvider({ policy: "public-builds,egress=metadata", catalogFetch: async () => Response.json({ data: [{
      id, type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"], context_window: 8192,
      pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 },
    }] }) });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!,
      normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
    assert.deepEqual(calls, ["/.well-known/tinfoil-proxy", "/catalog"]);
    assert.equal(integration.getReport().routeDecisions?.filter(d => d.reason.includes("TEE_V3_QUALIFICATION_PENDING")).length, 2);
  } finally { globalThis.fetch = original; }
});

test("a v3 project cannot silently change to a legacy release path", async () => {
  let classic = 0;
  const candidate = { model: "glm-5-3" as const, host, expectedV3: true, signal: AbortSignal.timeout(30000),
    evidenceFetch: async () => Response.json({ collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v2" }),
    verifyArtifacts: async () => { classic++; throw new Error("legacy helper should not run"); } };
  for (const attestationRelay of [undefined, "inference-gateway.tinfoil.sh"] as const) {
    await assert.rejects(appraiseWorker({ ...candidate, attestationRelay }), /TEE_ENVELOPE_REJECTED/);
  }
  assert.equal(classic, 0);
});

test("a classic host cannot switch to a v3 envelope and release endpoint keys", async () => {
  let requests = 0;
  await assert.rejects(appraiseWorker({ model: "glm-5-3", host, signal: AbortSignal.timeout(30000),
    evidenceFetch: async (input, init) => {
      assert.equal(++requests, 1);
      assert.equal(new Headers(init?.headers).get("authorization"), null);
      assert.equal(new URL(String(input)).hostname, host);
      return Response.json({ collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3" });
    } }), /TEE_V3_QUALIFICATION_PENDING/);
  assert.equal(requests, 1);
});
