import assert from "node:assert/strict";
import { test } from "node:test";
import { createTinfoilProvider } from "../packages/tinfoil/src/index.js";
import { discoverTinfoilWorkers } from "../packages/tinfoil/src/worker-discovery.js";
import { runWorkerV3Helper } from "../packages/tinfoil/src/wasm-verifiers.js";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { appraiseWorker } from "../packages/tinfoil/src/worker-appraisal.js";

const models = ["deepseek-v4-1-flash", "deepseek-v4-1-flash-1214", "gemma4-31b", "glm-5-3", "gpt-oss-120b",
  "inkling-2-small", "kimi-k3-1-pro", "llama3-3-70b", "gpt-oss-safeguard-120b"];
const model = models[1]!;
const host = "worker-inf3-throughput-0.tinfoil.containers.tinfoil.dev";
test("the same reviewed chat profiles cover both routes, not shared services or arbitrary safety endpoints", async () => {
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

test("both v3 helper modes enforce the strict WASI input boundary", async () => {
  for (const inspect of [false, true]) {
    const result = await runWorkerV3Helper('{"model":"sample","model":"other","envelope":{"unknown":"sensitive"}}', inspect, AbortSignal.timeout(30000));
    assert.equal(result.code, 1);
    assert.equal(result.stdout.trim(), "TEE_ENVELOPE_REJECTED");
  }
});

test("native gateway dispatch rejects malformed v3 evidence before sending credentials or a prompt", async () => {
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
    return Response.json({ challenge: { nonce: url.searchParams.get("nonce") }, collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3" });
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
    assert.deepEqual(calls, ["/catalog", "/.well-known/tinfoil-attestation"]);
    assert.equal(integration.getReport().publicBuildVerification, "not-established");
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

test("malformed v3 envelope cannot start artifact delivery or release endpoint keys", async () => {
  let requests = 0;
  await assert.rejects(appraiseWorker({ model: "gpt-oss-120b", host, signal: AbortSignal.timeout(30000),
    evidenceFetch: async (input, init) => {
      assert.equal(++requests, 1);
      assert.equal(new Headers(init?.headers).get("authorization"), null);
      assert.equal(new URL(String(input)).hostname, host);
      return Response.json({ collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3" });
    } }), /TEE_ENVELOPE_REJECTED/);
  assert.equal(requests, 1);
});
