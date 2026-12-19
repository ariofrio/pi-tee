import assert from "node:assert/strict";
import { test } from "node:test";
import { catalogModel, createTeeProvider, RouteRejection, TeeError, upstreamFailure, type RouteSecurity, type TeeRouteDefinition } from "pi-tee-core";
import { createPrivatemodeProvider } from "../packages/privatemode/src/index.js";
import { verifyPublicBuildArtifacts } from "../packages/tinfoil/src/public-build.js";
import { ratingsReport, rateLimitedFetch } from "../scripts/ratings.js";

const good: RouteSecurity = { provider: "Test", route: "new-route", cpuVerified: true,
  code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: ["private observation"] };
const commit = "a".repeat(40);
const key = "synthetic-secret";
function setup(routes: TeeRouteDefinition[], ids = ["new-model"]) {
  const baseUrl = "https://example.invalid/v1";
  return createTeeProvider({
    id: "test", name: "Test", apiKeyEnv: "TEST_KEY", baseUrl, routes, assumptions: [],
    catalogFetch: async () => Response.json({ data: ids.map(id => ({ id })) }),
    parseCatalog: () => ids.filter(id => id !== "unsupported").map(id => catalogModel({
      provider: "test", id, name: id, baseUrl, contextWindow: 1024, maxTokens: 128, reasoning: false, image: false, cost: {},
    })),
    openSdkTransport: async () => { throw Error("no dispatch"); },
  });
}

test("rates the live cross product including fallbacks and filtered IDs; never sends or returns private data", async () => {
  let sent = 0, disposed = 0;
  const fallback = { ...good, route: "new-fallback", code: 3 as const, gpu: 3 as const, egress: 3 as const };
  const integration = setup([good, fallback].map(security => ({
    id: security.route, potential: security, ...(security === good ? { modelIds: ["new-model"] } : { fallbackFor: good.route }),
    openSession: async ({ model, apiKey, policy }) => {
      assert.equal(apiKey, key);
      assert.equal(policy.verifier, "local");
      if (security === good) assert.notEqual(policy.gpu, "unchecked");
      if (model.id === "other") throw upstreamFailure("TEE_ATTESTATION_REJECTED", 429, "evidence");
      return { security, transport: { fetch: async () => { sent++; return new Response(); }, dispose: () => { disposed++; } } };
    },
  })), ["new-model", "other", "unsupported"]);
  const report = await ratingsReport([integration], () => key, commit);
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.commit, commit);
  assert.equal(report.rows.length, 6);
  assert.equal(disposed, 2);
  assert.equal(sent, 0);
  const [first, second, blocked, failed, unsupported] = report.rows;
  assert.deepEqual(first!.levels, { A: 1, H: 1, G: 1, X: 2, I: 3 });
  assert.equal(first!.tier1, true);
  assert.equal(first!.tightestPolicy, "public-builds,egress=metadata");
  assert.equal(first!.mostPermissivePolicy, "trust-provider-and-host");
  assert.match(first!.evidenceAt!, /Z$/);
  assert.equal(second!.tier1, false);
  assert.equal(second!.admitted, true);
  assert.equal(second!.tightestPolicy, "trust-provider-and-host,host=current");
  assert.equal(blocked!.error?.code, "TEE_MODEL_UNAVAILABLE");
  assert.equal(blocked!.error?.reason, "route.modelIds");
  assert.equal(blocked!.levels, null);
  assert.deepEqual(failed!.error?.upstream, { status: 429, class: "rate-limited" });
  assert.equal(unsupported!.error?.code, "TEE_MODEL_UNAVAILABLE");
  assert.doesNotMatch(JSON.stringify(report), /synthetic-secret|private observation/);
});

test("mismatched, expired, malformed and unverified sessions cannot qualify; preserve safe inner failures", async () => {
  let disposed = 0;
  const integration = setup(["wrong", "expired", "bad-admission", "unverified", "failed", "unknown"].map(id => ({
    id, potential: { ...good, route: id },
    openSession: async () => {
      if (id === "failed") throw Object.assign(new TeeError("TEE_PUBLIC_BUILD_REJECTED", key), { cause: new TeeError("TEE_CPU_POLICY_REJECTED", key) });
      if (id === "unknown") throw Error(key);
      return { security: { ...good, route: id === "wrong" ? "other" : id, cpuVerified: id !== "unverified" },
        admission: id === "bad-admission" ? {} as never : undefined,
        transport: { fetch, expiresAt: id === "expired" ? 0 : undefined, dispose: () => { disposed++; } } };
    },
  })));
  const report = await ratingsReport([integration], () => key, commit);
  assert.ok(report.rows.every(row => !row.tier1 && !row.admitted && !row.levels && !row.mostPermissivePolicy));
  assert.equal(disposed, 8);
  assert.equal(report.rows[1]!.error?.code, "TEE_PUBLIC_SESSION_REJECTED");
  assert.equal(report.rows[2]!.error?.code, "TEE_PUBLIC_SESSION_REJECTED");
  assert.equal(report.rows[4]!.error?.cause, "TEE_CPU_POLICY_REJECTED");
  assert.doesNotMatch(JSON.stringify(report), /synthetic-secret/);
});

test("default admission includes the build refinement, not just the displayed levels", async () => {
  const integration = setup([{ id: good.route, potential: good, openSession: async () => ({
    security: { ...good, build: 4 }, transport: { fetch },
  }) }]);
  const [row] = (await ratingsReport([integration], () => key, commit)).rows;
  assert.equal(row!.admitted, true);
  assert.equal(row!.tier1, false);
  assert.equal(row!.tightestPolicy, "trust-provider,code=fixed-private");
  assert.equal(integration.getReport().lastRequest, "not-run");
});

test("a local GPU requirement changes the weakest rating without adding probes or trusting the wrong mode", async () => {
  const marked = { ...good, requiresLocalGpuAppraisal: true as const };
  const integration = setup([{ id: good.route, potential: good, openSession: async () => ({
    security: marked, transport: { fetch },
  }) }]);
  const [row] = (await ratingsReport([integration], () => key, commit)).rows;
  assert.equal(row!.tier1, true);
  assert.equal(row!.policy, "trust-provider-and-host,host=outdated-firmware,gpu=gaps");
  assert.equal(row!.mostPermissivePolicy, row!.policy);
  assert.equal(row!.tightestPolicy, "public-builds,egress=metadata");
  assert.deepEqual(row!.attempts, []);

  // Even a catalog implementation that returns a marked result on its
  // unchecked attempt must not turn the failed checked sample into approval.
  const modes: string[] = [];
  const catalog = await integration.discoverRatings(key, AbortSignal.timeout(5000));
  catalog.routes[0]!.appraise = async (_, mode) => {
    modes.push(mode);
    if (mode !== "trust-provider-and-host") throw new TeeError("TEE_GPU_POLICY_REJECTED");
    return { security: marked, checkedAt: Date.now() };
  };
  const [blocked] = (await ratingsReport([{ ...integration, discoverRatings: async () => catalog }], () => key, commit)).rows;
  assert.deepEqual(modes, [row!.policy, "trust-provider-and-host"]);
  assert.equal(blocked!.admitted, false);
  assert.equal(blocked!.mostPermissivePolicy, null);
  assert.equal(blocked!.tightestPolicy, null);
});

test("unchecked GPU approval requires its own fresh session, never a rejected candidate", async () => {
  const security = { ...good, host: 2 as const, gpu: 3 as const };
  const integration = setup([{ id: good.route, potential: good, openSession: async ({ policy }) => {
    if (policy.gpu !== "unchecked") throw new RouteRejection(security);
    return { security, transport: { fetch } };
  } }]);
  const [row] = (await ratingsReport([integration], () => key, commit)).rows;
  assert.equal(row!.admitted, true);
  assert.equal(row!.tier1, false);
  assert.equal(row!.levels?.G, 3);
  assert.equal(row!.tightestPolicy, "public-builds-trust-host,egress=metadata,host=outdated-firmware");
});

test("live discovery errors preserve the HTTP class without publishing any catalog", async () => {
  const integration = createPrivatemodeProvider({ networkFetch: async () => new Response(key, { status: 503 }) });
  const report = await ratingsReport([integration], () => key, commit);
  assert.equal(report.catalogErrors[0]?.error.code, "TEE_CATALOG_FAILED");
  assert.equal(report.catalogErrors[0]?.error.upstream?.status, 503);
  assert.equal(report.rows.length, 0);
  assert.doesNotMatch(JSON.stringify(report), /synthetic-secret/);
});

test("Privatemode ratings use credentialed live discovery, not the snapshot; no key means incomplete", async () => {
  let requests = 0;
  const integration = createPrivatemodeProvider({ networkFetch: async (input, init) => {
    requests++;
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer " + key);
    assert.match(String(input), /\/models$/);
    return Response.json({ data: [{ id: "not-in-snapshot" }] });
  } });
  const report = await ratingsReport([integration], () => key, commit);
  assert.equal(requests, 1);
  assert.deepEqual(report.rows.map(r => r.model), ["not-in-snapshot"]);
  assert.equal(report.rows[0]?.error?.code, "TEE_MODEL_UNAVAILABLE");
  const missing = await ratingsReport([integration], () => undefined, commit);
  assert.equal(missing.catalogErrors[0]?.error.code, "TEE_API_KEY_REQUIRED");
  assert.equal(missing.rows.length, 0);
});

test("Privatemode ratings appraise new tool models and aliases without publishing or sending a prompt", async () => {
  const paths: string[] = [];
  const tasks = ["generate", "tool_calling"];
  const integration = createPrivatemodeProvider({ networkFetch: async (input, init) => {
    const request = new Request(input, init);
    paths.push(new URL(request.url).pathname);
    if (request.url.endsWith("/v1/models")) return Response.json({ data: [
      { id: "new-chat", tasks }, { id: "new-latest", tasks }, { id: "not-chat", tasks: ["generate"] },
    ] });
    return new Response(null, { status: 503 });
  } });
  const report = await ratingsReport([integration], () => key, commit);
  assert.deepEqual(report.rows.map(r => [r.model, r.error?.code]), [
    ["new-chat", "TEE_WORKLOAD_PIN_REJECTED"], ["new-latest", "TEE_WORKLOAD_PIN_REJECTED"],
    ["not-chat", "TEE_MODEL_UNAVAILABLE"],
  ]);
  assert.deepEqual(paths, ["/v1/models", "/privatemode/v2/manifest.json", "/privatemode/v2/manifest.json"]);
  assert.equal(integration.getReport().catalogModels, 0);
});

test("the Tinfoil helper's allowlisted envelope rejection reaches ratings directly", async () => {
  await assert.rejects(verifyPublicBuildArtifacts({ raw: "{}", nonce: "0".repeat(64), repo: "test/example",
    signal: AbortSignal.timeout(15000), evidenceFetch: async () => { throw Error(); } }),
  (error: unknown) => error instanceof TeeError && error.code === "TEE_ENVELOPE_REJECTED" && error.cause === undefined);
});

for (const host of ["kdsintf.amd.com", "api.chutes.ai"]) {
  for (const retry of [undefined, "not-a-date"]) {
    test(`${host}: a 429 with ${retry ? "malformed" : "missing"} Retry-After stops only that host for the run`, async () => {
      let now = 0;
      const calls: number[] = [];
      const limited = rateLimitedFetch(async input => {
        calls.push(now);
        if (new URL(String(input)).hostname !== host) return new Response();
        return new Response(null, { status: 429, headers: retry ? { "retry-after": retry } : {} });
      }, () => now, async ms => { now += ms; });
      const requests = await Promise.allSettled([1, 2, 3].map(id => limited(`https://${host}/instances/${id}/evidence`)));
      assert.deepEqual(calls, [0]);
      assert.deepEqual(requests.map(r => r.status), ["fulfilled", "rejected", "rejected"]);
      assert.equal(requests[0]!.status === "fulfilled" && requests[0]!.value.status, 429);
      now += 60_000;
      await assert.rejects(limited(`https://${host}/another-path`),
        (error: unknown) => error instanceof TeeError && error.upstream?.class === "rate-limited");
      assert.equal((await limited("https://api.github.com/other")).status, 200);
      assert.deepEqual(calls, [0, 60_000]);
    });
  }
}

test("paces each evidence call, honors KDS Retry-After and stops at GitHub's remaining budget", async () => {
  let now = 0;
  const calls: number[] = [];
  const limited = rateLimitedFetch(async () => {
    calls.push(now);
    return new Response(null, { status: calls.length === 3 ? 429 : 200, headers: { "retry-after": "7", "x-ratelimit-remaining": "0" } });
  }, () => now, async ms => { now += ms; });
  const evidence = "https://api.chutes.ai/instances/example/evidence?nonce=1";
  await Promise.all([limited(evidence), limited(evidence)]);
  assert.ok(calls[1]! >= 2000);
  await limited("https://kdsintf.amd.com/a");
  await limited("https://kdsintf.amd.com/b");
  assert.ok(calls[3]! - calls[2]! >= 7000);
  await limited("https://api.github.com/a");
  await assert.rejects(limited("https://api.github.com/b"));
  assert.equal(calls.length, 5);
});
