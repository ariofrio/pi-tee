import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { parsePolicy } from "pi-tee-core";
import { V3_PROFILE_MODELS } from "../packages/tinfoil/src/wasm-artifacts.js";

const full = ["inkling-2-small", "kimi-k3-1-pro", "gpt-oss-safeguard-120b", "llama3-3-70b"];
const runtime = process.version === "v26.15.0" && !process.versions.bun && process.platform === "linux" && process.arch === "x64";
const checked = "trust-provider-and-host,host=outdated-firmware,gpu=gaps";
const catalog = (id: string) => async () => Response.json({ data: [{ id, type: id.includes("safeguard") ? "safety" : "chat",
  tool_calling: true, endpoints: ["/v1/chat/completions"], context_window: 8192,
  pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 } }] });
const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
const options = { apiKey: "synthetic", maxRetries: 5 };

// Node's per-file test process isolates the synthetic verifier and wire.
(runtime ? test : test.skip)("standalone diagnostics appraise freshly without authorizing either inference API", async () => {
  const { Socket } = await import("node:net");
  const connect = Socket.prototype.connect;
  Socket.prototype.connect = () => { throw Error("network forbidden"); };
  const { registerHooks } = await import("node:module");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { calls, delivery, levels } = await import("./fixtures/tinfoil-qualified.js");
  const dir = await mkdtemp(tmpdir() + "/qualified-");
  const original = globalThis.fetch, cache = process.env.XDG_CACHE_HOME;
  const saved = ["PI_TEE_POLICY", "PI_TEE_OFFLINE"].map(name => [name, process.env[name]] as const);
  for (const [name] of saved) delete process.env[name];
  process.env.XDG_CACHE_HOME = dir;
  globalThis.fetch = delivery;
  const hooks = registerHooks({ resolve(id, ctx, next) {
    if ((id === "pi-tee-core" && /\/(worker-appraisal|direct)\.[jt]s$/.test(ctx.parentURL ?? "")) ||
        (id.startsWith("./wasm-verifiers.") && /\/v3-artifacts\.[jt]s$/.test(ctx.parentURL ?? "")))
      return { url: new URL("./fixtures/tinfoil-qualified.ts", import.meta.url).href, shortCircuit: true };
    return next(id, ctx);
  } });
  try {
    const { createTinfoilProvider } = await import("../packages/tinfoil/src/index.js");
    const { ratingsReport } = await import("../scripts/ratings.js");
    const { appraiseGatewayCandidates, openRatedGatewayTransport } = await import("../packages/tinfoil/src/gateway.js");
    const { gatewayReplicas } = await import("../packages/tinfoil/src/worker-appraisal.js");
    const { default: extension } = await import("../packages/tinfoil/dist/extension.js");
    for (const id of full) {
      // A direct extension import is not proof of a qualified Pi host.
      globalThis.fetch = (input, init) => new URL(new Request(input, init).url).pathname === "/v1/models"
        ? catalog(id)() : delivery(input, init);
      let native!: ReturnType<typeof createTinfoilProvider>["provider"];
      let show!: (args: string, ctx: unknown) => Promise<void>;
      await extension({ registerProvider(provider: typeof native) { native = provider; },
        on() {}, registerCommand(_name: string, command: { handler: typeof show }) { show = command.handler; },
      } as unknown as Parameters<typeof extension>[0]);
      const prior = [calls.nonces.length, calls.sends.length];
      assert.equal((await native.streamSimple(native.getModels()[0]!, context, options).result()).stopReason, "error");
      assert.deepEqual([calls.nonces.length, calls.sends.length], prior);
      let status = "";
      await show("status", { ui: { notify(text: string) { status = text; }, setStatus() {} } });
      assert.match(status, /TEE_V3_QUALIFICATION_PENDING/);
      for (const route of ["auto", "gateway"] as const) {
        const app = createTinfoilProvider({ route, catalogFetch: catalog(id),
          ...(route === "gateway" && { requiredGeneration: "v3", policy: "public-builds,egress=metadata,appraisal=reuse" }) });
        await app.initializeCatalog();
        for (const api of ["streamSimple", "stream"] as const) {
          const result = await app.provider[api](app.provider.getModels()[0]!, context, options).result();
          assert.equal(result.stopReason, "error");
          assert.match(JSON.stringify(app.getReport()), /TEE_V3_QUALIFICATION_PENDING/);
          assert.deepEqual([calls.nonces.length, calls.sends.length], prior);
        }
      }
      const before = calls.nonces.length, sent = calls.sends.length;
      levels.push("h2", "g2", "ok");
      const [row] = (await ratingsReport([createTinfoilProvider({ route: "gateway", catalogFetch: catalog(id) })],
        () => "synthetic", "test", 2)).rows;
      assert.equal(row?.evidence?.axes.G.criteria.devicePolicy, "verified");
      assert.equal(row?.evidence?.axes.G.criteria.servingInventory, "verified");
      assert.equal(row?.evidence?.eligibility.generation, "v3");
      assert.equal(row?.policy, checked);
      assert.equal(row?.tier1, true);
      assert.equal(row?.mostPermissivePolicy, checked);
      assert.equal(row?.tightestPolicy, "public-builds,egress=metadata");
      assert.deepEqual(row?.levels, { A: 1, H: 1, G: 1, X: 2, I: 3 });
      assert.equal(calls.nonces.length, before + 3);
      assert.equal(calls.sends.length, sent);
    }
    for (const version of [1, 2] as const) {
      const backup = globalThis.fetch;
      const start = calls.nonces.length;
      globalThis.fetch = async () => Response.json({});
      try {
        const [bad] = (await ratingsReport([createTinfoilProvider({ route: "gateway", catalogFetch: catalog(full[0]!) })],
          () => "synthetic", "test", version)).rows;
        assert.equal(bad?.error?.code, "TEE_WORKER_DISCOVERY_UNAVAILABLE");
        assert.equal(bad?.attempts.length, 1);
        assert.equal(bad?.policy, checked);
        assert.equal(calls.nonces.length, start);
      } finally { globalThis.fetch = backup; }
      const before = calls.nonces.length;
      levels.push("config");
      const [row] = (await ratingsReport([createTinfoilProvider({ route: "gateway", catalogFetch: catalog(full[0]!) })],
        () => "synthetic", "test", version)).rows;
      assert.equal(row?.error?.code, "TEE_RUNTIME_CONFIG_REJECTED");
      assert.equal(row?.policy, checked);
      assert.equal(row?.attempts.length, 1);
      assert.equal(row?.levels, null);
      assert.equal(row?.evidence?.appraisal, version === 2 ? "incomplete" : undefined);
      assert.equal(calls.nonces.length - before, 1);
      assert.equal(calls.sends.length, 0);
    }
    for (const [verdict, count] of [["h2", 8], ["g2", 8], ["g3", 1]] as const) {
      const before = calls.nonces.length;
      levels.push(...Array(count).fill(verdict));
      const [row] = (await ratingsReport([createTinfoilProvider({ route: "gateway", catalogFetch: catalog(full[0]!) })],
        () => "synthetic", "test", 2)).rows;
      assert.equal(calls.nonces.length - before, count);
      assert.equal(row?.attempts.length, 1);
      assert.equal(row?.levels, null);
      assert.equal(row?.evidence?.appraisal, "rejected");
      const axes = row!.evidence!.axes;
      assert.equal(axes.H.criteria.cpuPolicy, verdict === "h2" ? "failed" : "unverified");
      assert.equal(axes.H.criteria.hostFloors, "unverified");
      assert.equal(axes.G.criteria.devicePolicy, verdict === "h2" ? "not_checked" : "failed");
      assert.equal(axes.G.criteria.devices, verdict === "h2" ? "not_checked" : "unverified");
    }
    const signal = AbortSignal.timeout(30000);
    const caller = { ...parsePolicy(checked) };
    const session = await openRatedGatewayTransport(signal, full[0]!, caller);
    assert.equal(session.security.requiresLocalGpuAppraisal, true);
    assert.equal(session.security.workerGeneration, "v3");
    const attempts = calls.nonces.length;
    await assert.rejects(session.transport.fetch(session.transport.baseUrl + "/chat/completions",
      { method: "POST", body: JSON.stringify({ model: full[0], messages: [] }) }), /TEE_REQUEST_REJECTED/);
    await assert.rejects(appraiseGatewayCandidates(signal, full[0]!, caller, undefined, { dispatch: true }),
      /TEE_V3_QUALIFICATION_PENDING/);
    assert.equal(calls.nonces.length, attempts);
    assert.equal(calls.sends.length, 0);
    const [pending] = await appraiseGatewayCandidates(signal, full[0]!, caller);
    const drift = registerHooks({ resolve(id, ctx, next) {
      if (id === "@earendil-works/pi-coding-agent")
        return { url: new URL("../packages/core/dist/index.js", import.meta.url).href, shortCircuit: true };
      return next(id, ctx);
    } });
    try {
      assert.throws(() => gatewayReplicas(full[0]!, caller), /TEE_V3_QUALIFICATION_PENDING/);
      await assert.rejects(pending!.openTransport(), /TEE_V3_QUALIFICATION_PENDING/);
    } finally { drift.deregister(); }
    const picker = gatewayReplicas(full[0]!, caller);
    caller.gpu = "unchecked";
    const initial = calls.nonces.length;
    await assert.rejects(picker(signal), /TEE_POLICY_ROUTE_REJECTED/);
    assert.equal(calls.nonces.length, initial);
    for (const id of ["glm-5-3", "gpt-oss-120b"]) await assert.rejects(openRatedGatewayTransport(signal, id, parsePolicy()));
    const { openRatedPublicWorkerTransport, openPublicWorkerTransport, PUBLIC_BUILD_PROFILE } =
      await import("../packages/tinfoil/src/public-session.js");
    const direct = createTinfoilProvider({ route: "direct", catalogFetch: catalog(full[0]!) });
    await direct.initializeCatalog();
    const closed = calls.nonces.length;
    await assert.rejects(openPublicWorkerTransport(signal, full[0]!));
    await assert.rejects(openRatedPublicWorkerTransport(signal, full[0]!, parsePolicy(checked)));
    await assert.rejects(PUBLIC_BUILD_PROFILE.openSession({ signal, model: direct.provider.getModels()[0]! }));
    for (const mode of ["public-builds", "public-builds,egress=metadata,verifier=nras", "trust-provider-and-host"])
      await assert.rejects(openRatedGatewayTransport(signal, full[0]!, parsePolicy(mode)));
    await assert.rejects(openRatedGatewayTransport(signal, full[0]!, parsePolicy(), undefined,
      { dispatch: true, requiredGeneration: "classic" }));
    assert.equal(calls.nonces.length, closed);
    const before = calls.nonces.length;
    for (const level of ["g2", "g3"]) {
      levels.push(level);
      await assert.rejects(gatewayReplicas(full[0]!, parsePolicy(checked))(signal));
    }
    levels.push("g3");
    await assert.rejects(openRatedGatewayTransport(signal, full[0]!, parsePolicy(checked)));
    assert.equal(calls.nonces.length, before + 3);
    assert.equal(calls.sends.length, 0);
    assert.equal(new Set(calls.nonces).size, calls.nonces.length);
    assert.deepEqual(calls.checks, calls.nonces.map(() => false));
    assert.equal(calls.unexpected, 0);
  } finally {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    hooks.deregister();
    Socket.prototype.connect = connect;
    globalThis.fetch = original;
    if (cache === undefined) delete process.env.XDG_CACHE_HOME; else process.env.XDG_CACHE_HOME = cache;
    await rm(dir, { recursive: true, force: true });
  }
});

test("only complete gateway qualifications intersect the generated profiles, runtime and caller policy", async () => {
  const { qualifiedV3Gateway, V3_GATEWAY_QUALIFICATION } = await import("../packages/tinfoil/src/worker-profile.js");
  assert.ok(Object.isFrozen(V3_GATEWAY_QUALIFICATION) && Object.isFrozen(V3_GATEWAY_QUALIFICATION.fullSuites));
  assert.deepEqual(Object.keys(V3_GATEWAY_QUALIFICATION.fullSuites).sort(), [...full].sort());
  if (runtime) for (const [key, value] of [["platform", "darwin"], ["arch", "arm64"], ["version", "v26.15.1"]] as const) {
    const original = Object.getOwnPropertyDescriptor(process, key)!;
    try {
      Object.defineProperty(process, key, { value });
      assert.equal(qualifiedV3Gateway(full[0]), false);
    } finally { Object.defineProperty(process, key, original); }
  }
  const { gatewayReplicas, appraiseWorker } = await import("../packages/tinfoil/src/worker-appraisal.js");
  for (const id of [...V3_PROFILE_MODELS, "inkling-2-small-throughput", "new-chat", "constructor"]) {
    for (const mode of [undefined, checked, "public-builds", "public-builds,egress=metadata,verifier=nras",
      "trust-provider-and-host", "public-builds,egress=metadata,review=pinned", "public-builds,egress=metadata,build=reproduced"]) {
      const picker = () => gatewayReplicas(id, parsePolicy(mode));
      if (runtime && full.includes(id) && (!mode || mode === checked)) assert.doesNotThrow(picker);
      else assert.throws(picker);
    }
  }
  let gets = 0;
  for (const id of full) for (const attestationRelay of [undefined, "inference-gateway.tinfoil.sh"] as const) {
    await assert.rejects(appraiseWorker({ model: id, expectedV3: true, host: "worker-inf1.tinfoil.containers.tinfoil.dev",
      signal: AbortSignal.timeout(1000), attestationRelay, evidenceFetch: async () => { gets++; throw Error(); } }));
  }
  assert.equal(gets, 0);
});

(runtime ? test.skip : test)("unsupported runtimes cannot start v3 appraisal for dispatch or ratings", async () => {
  const { createTinfoilProvider } = await import("../packages/tinfoil/src/index.js");
  const original = globalThis.fetch;
  let attempts = 0;
  globalThis.fetch = async () => { attempts++; throw Error(); };
  try {
    for (const id of full) for (const route of ["auto", "gateway", "direct"] as const) {
      const app = createTinfoilProvider({ route, catalogFetch: catalog(id) });
      await app.initializeCatalog();
      const result = await app.provider.streamSimple(app.provider.getModels()[0]!, context, options).result();
      assert.equal(result.stopReason, "error");
      const ratings = await app.discoverRatings("synthetic", AbortSignal.timeout(5000));
      for (const r of ratings.routes.filter(r => r.id !== "tinfoil-router"))
        await assert.rejects(r.appraise(id, checked, AbortSignal.timeout(5000)));
    }
    assert.equal(attempts, 0);
  } finally { globalThis.fetch = original; }
});
