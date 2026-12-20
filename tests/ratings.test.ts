import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { bindAssessment, evidencePlan, deriveSecurity, canAppraise, assessmentDetails, catalogModel, createTeeProvider, RouteRejection, TeeError, upstreamFailure, type RouteSecurity, type TeeRouteDefinition } from "pi-tee-core";
import { createPrivatemodeProvider } from "../packages/privatemode/src/index.js";
import { verifyPublicBuildArtifacts } from "../packages/tinfoil/src/public-build.js";
import { ratingsReport, rateLimitedFetch } from "../scripts/ratings.js";

const good: RouteSecurity = { provider: "Test", route: "new-route", cpuVerified: true,
  code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: ["private observation"] };
const commit = "a".repeat(40);
const key = "synthetic-secret";
function setup(routes: TeeRouteDefinition[], ids = ["new-model"], policy?: string) {
  const baseUrl = "https://example.invalid/v1";
  return createTeeProvider({
    id: "test", name: "Test", policy, apiKeyEnv: "TEST_KEY", baseUrl, routes, assumptions: [],
    catalogFetch: async () => Response.json({ data: ids.map(id => ({ id })) }),
    parseCatalog: () => ids.filter(id => id !== "unsupported").map(id => catalogModel({
      provider: "test", id, name: id, baseUrl, contextWindow: 1024, maxTokens: 128, reasoning: false, image: false, cost: {},
    })),
    openSdkTransport: async () => { throw Error("no dispatch"); },
  });
}

const worker = evidencePlan({ anchor: "worker", required: ["publicClosure", "metadataOnly", "servingInventory", "deviceCommitment"], devices: "appraised" });
const identity = { route: "test-route", provider: "test", observed: [key] };
const verified = { model: "new-model", hosts: [1], verified: ["publicClosure", "metadataOnly", "servingInventory", "deviceCommitment"], gpu: 1 } as const;

test("closed evidence determines the bound and verdict, not route or model labels", () => {
  const strict = "public-builds,egress=metadata";
  const optional = evidencePlan({ anchor: "worker", required: [], optional: worker.required, devices: "appraised" });
  const security = deriveSecurity(optional, identity, verified);
  assert.equal(canAppraise(optional, strict), true);
  assert.equal(security.code, 1);
  assert.equal(security.egress, 2);
  assert.equal(security.gpu, 1);
  assert.deepEqual(assessmentDetails(security), assessmentDetails(deriveSecurity(optional, { ...identity, provider: "other", route: "other" }, verified)));
  const partial = deriveSecurity(optional, identity, { hosts: [1, 2], verified: ["deviceCommitment"], gpu: 1 });
  assert.deepEqual([partial.code, partial.host, partial.gpu, partial.egress], [3, 2, 3, 3]);
  assert.equal(assessmentDetails(partial).G.criteria.servingInventory, "unverified");
  assert.equal(assessmentDetails(partial).G.criteria.devices, "verified");
  const unsupported = evidencePlan({ anchor: "worker", required: [], devices: "unsupported" });
  assert.equal(canAppraise(unsupported, strict), false);
  for (const invalid of [{ hosts: [] }, { hosts: [1, 0] }, { hosts: ["1"] }, { verified: [] }, { gpu: 4 },
    { verified: [...verified.verified, "publicClosure"] }, { verified: [...verified.verified, "noEgress"] }]) {
    assert.throws(() => deriveSecurity(worker, identity, { ...verified, ...invalid } as never), /TEE_/);
  }
  assert.throws(() => deriveSecurity(unsupported, identity, verified), /TEE_/);
});

test("each criterion is bounded and cannot leak verifier text", () => {
  const details = assessmentDetails(deriveSecurity(worker, { ...identity, isolationCriteria: [
    { id: "C1", status: "meets", detail: key }, { id: "C1", status: "fails", detail: key },
    { id: "C2", status: "partial", detail: key },
  ] }, verified));
  assert.equal(details.I.criteria.C1, "failed");
  assert.equal(details.I.criteria.C2, "unverified");
  assert.equal(details.I.criteria.C3, "unverified");
  assert.doesNotMatch(JSON.stringify(details), /synthetic-secret/);
});

test("the same planned checks can establish a stronger outcome without a second estimate", async () => {
  const plan = evidencePlan({ ...worker, optional: ["noEgress"] });
  const app = setup([{ id: identity.route, plan, openSession: async ({ model }) => bindAssessment({
    security: deriveSecurity(plan, identity, { ...verified, model: model.id,
      verified: model.id === "stronger" ? [...verified.verified, "noEgress"] : verified.verified }),
    transport: { fetch },
  }) }], ["current", "stronger"]);
  const rows = (await ratingsReport([app], () => key, commit, 2)).rows;
  assert.deepEqual(rows.map(r => [r.tier1, r.tightestPolicy, r.levels?.X]), [
    [true, "public-builds,egress=metadata", 2], [true, "public-builds", 1],
  ]);
});

test("rejections cannot inject levels, expired sessions, foreign receipts or arbitrary fields", async () => {
  for (const kind of ["raw", "foreign", "bad", "expired", "changed isolation"]) {
    const app = setup([{ id: identity.route, plan: worker, openSession: async () => {
      const security = deriveSecurity(worker, { ...identity, requiresLocalGpuAppraisal: true },
        { ...verified, gpu: 3, model: kind === "foreign" ? "other" : verified.model });
      if (kind === "expired") return bindAssessment({ security, transport: { fetch, expiresAt: 0 } });
      if (kind === "changed isolation") return bindAssessment({ security: { ...security, isolationCriteria: [] }, transport: { fetch } });
      throw new RouteRejection(kind === "raw" ? { ...good, route: identity.route } :
        kind === "bad" ? { ...security, build: key as never } : security);
    } }]);
    const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
    assert.equal(row?.levels, null, kind);
    assert.doesNotMatch(JSON.stringify(row), /synthetic-secret/);
  }
  assert.equal(assessmentDetails({ ...good, build: key as never }).B.level, null);
});

test("an unclassified verifier interruption does not mean checks were skipped or failed", async () => {
  const app = setup([{ id: identity.route, plan: worker, openSession: async () => {
    throw new TeeError("TEE_ATTESTATION_REJECTED");
  } }]);
  const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
  assert.equal(row?.evidence?.appraisal, "incomplete");
  assert.equal(row?.evidence?.axes.H.criteria.cpuBinding, "unverified");
  assert.equal(row?.evidence?.axes.I.criteria.C1, "unverified");
  assert.equal(row?.levels, null);
});

test("checked-only expiry after handoff cannot be replaced by an unchecked sample", async () => {
  for (const failure of ["proof", "admission", "transport", "dispose"]) for (const version of [1, 2] as const) {
    let calls = 0;
    const app = setup([{ id: identity.route, plan: worker, openSession: async () => {
      calls++;
      const security = deriveSecurity(worker, { ...identity, requiresLocalGpuAppraisal: true },
        { ...verified, expiresAt: failure === "proof" ? 1 : undefined });
      return bindAssessment({ security, admission: failure === "admission" ? {} as never : undefined,
        transport: { fetch, expiresAt: failure === "transport" ? 0 : Date.now() + 10000,
          dispose() { if (failure === "dispose") throw new TeeError("TEE_PUBLIC_SESSION_REJECTED"); } } });
    } }]);
    const [row] = (await ratingsReport([app], () => key, commit, version)).rows;
    assert.equal(row?.error?.code, "TEE_PUBLIC_SESSION_REJECTED");
    assert.equal(row?.levels, null);
    assert.equal(row?.attempts.length, 1);
    assert.equal(calls, 1);
    assert.equal(row?.evidence?.appraisal, version === 2 ? "incomplete" : undefined);
  }
});

test("a fresh transport cannot extend an expired assessment or make it reportable", async () => {
  for (const gpu of [1, 3] as const) {
    const app = setup([{ id: identity.route, plan: worker, openSession: async () => bindAssessment({
      security: deriveSecurity(worker, { ...identity, requiresLocalGpuAppraisal: true }, { ...verified, gpu, expiresAt: 1 }),
      transport: { fetch, expiresAt: Date.now() + 10000 },
    }) }]);
    const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
    assert.equal(row?.levels, null);
    assert.equal(row?.admitted, false);
  }
});

test("a rethrown rejection cannot borrow a previous model's validation", async () => {
  let prior: unknown;
  const app = setup([{ id: identity.route, plan: worker, openSession: async ({ model }) => {
    if (prior) throw prior;
    throw new RouteRejection(deriveSecurity(worker, { ...identity, requiresLocalGpuAppraisal: true },
      { ...verified, model: model.id, gpu: 3, expiresAt: Date.now() + 30000 }));
  } }], ["first", "second"]);
  const catalog = await app.discoverRatings(key, AbortSignal.timeout(5000));
  try { await catalog.routes[0]!.appraise("first", "trust-provider-and-host", AbortSignal.timeout(5000)); }
  catch (error) { prior = error; }
  assert.ok(prior instanceof RouteRejection);
  const rows = (await ratingsReport([app], () => key, commit, 2)).rows;
  for (const row of rows) assert.equal(row.levels, null);
});

test("retained rejection requires current scoped evidence, not just a RouteRejection", async () => {
  for (const expired of [false, true]) {
    const app = setup([{ id: identity.route, plan: worker, openSession: async () => {
      const security = deriveSecurity(worker, { ...identity, requiresLocalGpuAppraisal: true },
        { ...verified, gpu: 3, expiresAt: expired ? 1 : Date.now() + 30000 });
      throw new RouteRejection(security);
    } }]);
    const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
    assert.equal(row?.admitted, false);
    assert.equal(row?.levels?.G, expired ? undefined : 3);
    assert.equal(row?.evidence?.appraisal, expired ? "incomplete" : "policy_rejected");
  }
});

test("a runner-up expiring during receipt validation cannot discard a live stronger offer", async () => {
  const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
  const realNow = Date.now;
  for (const api of ["stream", "streamSimple"] as const) for (const flip of [1, 2, 3, 4, 5]) {
    const sent: string[] = [];
    const now = realNow(), hash = "a".repeat(64);
    let reads = 0;
    const open = (id: string) => ({
      fetch: async () => {
        sent.push(id);
        return new Response('data: {"id":"c","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
          { headers: { "content-type": "text/event-stream" } });
      },
    });
    const app = setup([{
      id: identity.route, plan: worker,
      openSession: async () => { throw Error("unexpected eager open"); },
      appraiseCandidates: async ({ model }) => {
        const offers = ([1, 2] as const).map(host => {
          const expiresAt = now + (host === 1 ? 60000 : 10);
          return bindAssessment({
            security: deriveSecurity(worker, identity, { ...verified, hosts: [host], expiresAt }),
            admission: { profile: "test", model: model.id, checkedAt: now, expiresAt, authorityPolicyDigest: hash,
              workloadDigest: hash, platformDigest: hash, cvmManifestDigest: hash, imageDigest: hash, configDigest: hash },
            available: () => Date.now() < expiresAt,
            openTransport: async () => open("H" + host),
          });
        });
        // Advance between the first admission read and the last receipt read.
        Date.now = () => now + (++reads >= flip ? 10 : 0);
        return offers;
      },
    }, {
      id: "router", potential: { ...good, route: "router", code: 3, host: 3, gpu: 3, egress: 3 },
      openSession: async () => ({ security: { ...good, route: "router", code: 3, host: 3, gpu: 3, egress: 3 }, transport: open("router") }),
    }], ["new-model"], "trust-provider-and-host");
    await app.initializeCatalog();
    try {
      const result = await app.provider[api](app.provider.getModels()[0]!, context, { apiKey: key }).result();
      assert.equal(result.stopReason, "stop");
      assert.equal(app.getReport().routeDecisions?.find(d => d.picked)?.route, identity.route, api + ":" + flip);
      assert.deepEqual(sent, ["H1"]);
    } finally { Date.now = realNow; }
  }
});

test("native APIs only use their own session; unchecked ties never open the fallback", async () => {
  const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
  for (const api of ["stream", "streamSimple"] as const) {
    let opens = 0, sends = 0, replay = false;
    let saved: ReturnType<typeof deriveSecurity>;
    const app = setup([identity.route, "other"].map((route, i) => ({
      id: route, plan: worker, fallbackFor: i ? identity.route : undefined,
      openSession: async () => {
        opens++;
        if (i) throw Error("fallback attempted");
        const security = deriveSecurity(worker, identity, { ...verified, gpu: undefined });
        const transport = { fetch: async () => {
          sends++;
          return new Response('data: {"id":"c","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
            { headers: { "content-type": "text/event-stream" } });
        } };
        if (replay) return bindAssessment({ security: saved, transport });
        saved = security;
        return bindAssessment({ security, transport });
      },
    })), ["new-model"], "trust-provider-and-host");
    await app.initializeCatalog();
    const call = () => app.provider[api](app.provider.getModels()[0]!, context, { apiKey: key }).result();
    assert.equal((await call()).stopReason, "stop");
    assert.deepEqual([opens, sends], [1, 1]);
    replay = true;
    assert.equal((await call()).stopReason, "error");
    assert.equal(sends, 1);
  }
});

test("even the same route and model cannot attach yesterday's receipt to a new session", async () => {
  const stale = deriveSecurity(worker, identity, verified);
  const app = setup([{ id: identity.route, plan: worker, openSession: async () => ({ security: stale, transport: { fetch } }) }]);
  const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
  assert.equal(row?.admitted, false);
  assert.equal(row?.levels, null);
});

test("plan routes never admit raw levels, spliced evidence or a changed verdict", async () => {
  const earned = deriveSecurity(worker, identity, { ...verified, hosts: [2] });
  for (const security of [{ ...good, route: identity.route }, { ...earned, host: 1 as const },
    deriveSecurity(worker, identity, { ...verified, model: "other" }),
    { ...earned, evidence: structuredClone(earned.evidence) }, deriveSecurity(evidencePlan(worker), identity, verified)]) {
    const app = setup([{ id: identity.route, plan: worker, openSession: async () => ({ security, transport: { fetch } }) }]);
    const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
    assert.equal(row?.admitted, false);
    assert.equal(row?.levels, null);
  }
});

test("v2 separates preflight from actual evidence without extra samples or private fields", async () => {
  let calls = 0;
  const app = setup([{ id: identity.route, plan: worker, openSession: async () => {
    calls++;
    return bindAssessment({ security: deriveSecurity(worker, identity, verified), transport: { fetch } });
  } }], ["new-model", "unsupported"]);
  const report = await ratingsReport([app], () => key, commit, 2);
  assert.equal(report.schemaVersion, 2);
  assert.equal(calls, 1);
  const [row, blocked] = report.rows;
  assert.equal(row!.tier1, true);
  assert.equal(row!.evidence!.axes.G.criteria.servingInventory, "verified");
  assert.equal(row!.evidence!.axes.A.level, 1);
  assert.equal(row!.evidence!.axes.B.level, 3);
  assert.equal(blocked!.evidence!.appraisal, "not_run");
  assert.equal(blocked!.evidence!.axes.H.level, null);
  assert.doesNotMatch(JSON.stringify(report), /synthetic-secret/);
});

test("observed results, not a stale planning estimate, determine default and tightest policy", async () => {
  const app = setup([{ id: good.route, potential: { ...good, code: 3, egress: 3 }, openSession: async () => ({
    security: good, transport: { fetch },
  }) }]);
  const [row] = (await ratingsReport([app], () => key, commit)).rows;
  assert.equal(row!.tier1, true);
  assert.equal(row!.tightestPolicy, "public-builds,egress=metadata");
});

test("a pending suite blocks before worker appraisal, not a failed hardware rating", async () => {
  const { createTinfoilProvider } = await import("../packages/tinfoil/src/index.js");
  const id = "deepseek-v4-1-flash-1214";
  const app = createTinfoilProvider({ route: "gateway", catalogFetch: async () => Response.json({ data: [{
    id, type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"], context_window: 8192,
    pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 },
  }] }) });
  const [row] = (await ratingsReport([app], () => key, commit, 2)).rows;
  assert.equal(row?.error?.code, "TEE_V3_QUALIFICATION_PENDING");
  assert.equal(row?.levels, null);
  assert.equal(row?.evidence?.eligibility.blocked, "suite");
  assert.equal(row?.evidence?.axes.H.criteria.cpuBinding, "not_checked");
  assert.equal(row?.attempts.length, 1);
});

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
