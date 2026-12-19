import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext, type Model } from "@earendil-works/pi-ai/compat";
import { createTeeProvider } from "../packages/core/src/provider.js";
import { RouteRejection, assessRoute, compareRoutes, weakestRoute, type RouteSecurity } from "../packages/core/src/security.js";
import { parsePolicy } from "../packages/core/src/policy.js";
import { TeeError } from "../packages/core/src/policy.js";
import { createTeeProvider as createCompiledTeeProvider, formatProviderReport } from "pi-tee-core";
import { selectPublicWorker } from "../packages/tinfoil/src/public-session.js";
import { openRatedGatewayTransport } from "../packages/tinfoil/src/gateway.js";

const model: Model<"openai-completions"> = { id: "m", provider: "test", name: "M", api: "openai-completions", baseUrl: "https://test.example/v1", reasoning: false, input: ["text"], contextWindow: 8192, maxTokens: 512, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };

const direct: RouteSecurity = { route: "tinfoil-direct", provider: "Tinfoil", cpuVerified: true, code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: [] };
const genoa = { ...direct, host: 2 as const };
test("a local GPU appraisal requirement survives composition without changing unmarked routes", () => {
  const marked = { ...direct, requiresLocalGpuAppraisal: true as const };
  const unchecked = parsePolicy("trust-provider-and-host");
  const remote = parsePolicy("public-builds,egress=metadata,verifier=nras");
  const checked = parsePolicy("trust-provider-and-host,host=outdated-firmware,gpu=gaps");
  for (const route of [marked, weakestRoute("mixed", "Test", [direct, marked])]) {
    assert.equal(assessRoute(unchecked, route).accepted, false);
    assert.equal(assessRoute(remote, route).accepted, false);
    assert.equal(assessRoute(checked, { ...route, gpu: 2 }).accepted, true);
    assert.equal(assessRoute(unchecked, { ...route, gpu: 3 }).accepted, false);
    assert.equal(assessRoute(parsePolicy(), route).accepted, true);
  }
  assert.equal(assessRoute(unchecked, { ...direct, gpu: 3 }).accepted, true);
  assert.equal(assessRoute(remote, direct).accepted, true);
});

const router: RouteSecurity = { route: "tinfoil-router", provider: "Tinfoil", cpuVerified: true, code: 3, host: 3, gpu: 3, egress: 3, observed: [] };
const near: RouteSecurity = { ...router, route: "near-direct", provider: "NEAR", host: 1 };
const gateway: RouteSecurity = { ...near, route: "near-gateway", host: 2 };

test("an equal-level Tinfoil gateway is used only when no direct worker qualifies", async () => {
  const model: Model<"openai-completions"> = { id: "m", provider: "test", name: "M", api: "openai-completions", baseUrl: "https://test.example/v1", reasoning: false, input: ["text"], contextWindow: 8192, maxTokens: 512, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
  for (const directAvailable of [true, false, "weaker"] as const) {
    const opened: string[] = [], sent: string[] = [];
    const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "public-builds-trust-host,egress=metadata,host=outdated-firmware,gpu=verified",
      parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [], openSdkTransport: async () => { throw Error(); },
      routes: [direct, { ...direct, route: "tinfoil-gateway" }].map(security => ({
        id: security.route, potential: security,
        ...(security.route === "tinfoil-gateway" ? { fallbackFor: "tinfoil-direct", preferenceReason: "Direct exposes the API key and metadata to fewer parties." } : {}),
        openSession: async () => {
          opened.push(security.route);
          if (security.route === "tinfoil-direct" && !directAvailable) throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
          return { security: directAvailable === "weaker" && security === direct ? genoa : security, transport: { fetch: async () => {
            sent.push(security.route);
            return new Response('data: {"id":"c","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n', { headers: { "content-type": "text/event-stream" } });
          } } };
        },
      })),
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(result.stopReason, "stop");
    assert.deepEqual(sent, [directAvailable === true ? "tinfoil-direct" : "tinfoil-gateway"]);
    assert.equal(opened.includes("tinfoil-gateway"), directAvailable !== true);
    if (directAvailable === true) assert.match(integration.getReport().routeDecisions!.find(r => r.route === "tinfoil-gateway")!.reason, /fewer parties/);
  }
});

test("the tightest documented policies admit each route and reject weaker evidence", () => {
  for (const [route, policy] of [
    [direct, "public-builds,egress=metadata"],
    [genoa, "public-builds-trust-host,egress=metadata,host=outdated-firmware,gpu=verified"],
    [router, "trust-provider-and-host"],
    [near, "trust-provider-and-host,host=current"],
    [gateway, "trust-provider-and-host,host=outdated-firmware"],
  ] as const) assert.equal(assessRoute(parsePolicy(policy), route).accepted, true, route.route);
  assert.equal(assessRoute(parsePolicy(), genoa).accepted, false);
  assert.equal(assessRoute(parsePolicy("trust-provider"), near).accepted, false);
  assert.equal(assessRoute(parsePolicy("trust-provider-and-host,host=current"), gateway).accepted, false);
  assert.equal(assessRoute(parsePolicy("public-builds"), direct).accepted, false);
  assert.equal(assessRoute(parsePolicy("trust-provider-and-host"), { ...near, cpuVerified: false }).accepted, false);
});

test("code then host then gpu then egress breaks incomparable ties; weakest plaintext component counts", () => {
  assert.ok(compareRoutes(genoa, near) < 0);
  assert.ok(compareRoutes(near, gateway) < 0);
  assert.ok(compareRoutes({ ...direct, gpu: 2 }, { ...direct, gpu: 3, egress: 1 }) < 0);
  assert.ok(compareRoutes(direct, { ...direct, egress: 3 }) < 0);
  assert.equal(compareRoutes(direct, { ...direct, build: 4 }), 0);
  const path = weakestRoute("near-gateway", "NEAR", [near, gateway]);
  assert.equal(path.host, 2);
  assert.equal(path.gpu, 3);
  assert.equal(path.code, 3);
  assert.match(assessRoute(parsePolicy("trust-provider-and-host"), { ...gateway, observed: ["Intel OutOfDate", "Hopper PPCIe", "driver R570"] }).gaps.join(" "), /OutOfDate/);
});

test("native dispatch appraises qualifying routes and sends the prompt only to the strongest admitted route", async () => {
  const model: Model<"openai-completions"> = { id: "m", provider: "test", name: "M", api: "openai-completions", baseUrl: "https://test.example/v1", reasoning: false, input: ["text"], contextWindow: 8192, maxTokens: 512, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
  const sends: string[] = [], closed: string[] = [];
  const integration = createTeeProvider({
    id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "trust-provider-and-host",
    parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [],
    openSdkTransport: async () => { throw Error("unexpected legacy route"); },
    routes: [router, near, genoa].map(security => ({
      id: security.route, potential: security,
      openSession: async () => ({ security, transport: {
        dispose: () => { closed.push(security.route); },
        fetch: async () => { sends.push(security.route); return new Response('data: {"id":"c","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n', { headers: { "content-type": "text/event-stream" } }); },
      } }),
    })),
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
  assert.equal(result.stopReason, "stop");
  assert.deepEqual(sends, ["tinfoil-direct"]);
  assert.deepEqual(closed.sort(), ["near-direct", "tinfoil-direct", "tinfoil-router"]);
  assert.match(integration.getReport().routeDecisions!.find(r => r.picked)?.reason ?? "", /code/);
});

test("local selection expiry keeps qualified keys for one send, not a late worker or the router", async () => {
  for (const id of ["tinfoil-direct", "tinfoil-gateway"]) {
    for (const policy of ["trust-provider-and-host", "public-builds-trust-host,egress=metadata"]) {
      for (const outcome of ["error", "budget", "late", "delayed-timer", "abort", "caller-timeout", "both", "expired", "runner-up"]) {
        const caller = new AbortController(), budget = new AbortController();
        const share = { signal: budget.signal, deadline: performance.now() + 60000 };
        const sent: string[] = [];
        let attempts = 0;
        const first = Date.now(), expiresAt = first + 60000;
        let now = first;
        const original = Date.now;
        Date.now = () => now;
        try {
          const transport = (name: string) => ({ fetch: async () => {
            sent.push(name);
            return new Response("", { status: 422 });
          } });
          const integration = createCompiledTeeProvider({
            id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy,
            parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [],
            openSdkTransport: async () => { throw Error("no legacy transport"); },
            routes: [{ id, potential: { ...direct, route: id }, openSession: async ({ signal, policy }) => {
              const selected = await selectPublicWorker("glm-5-3", signal, {
                budget: share,
                discover: async () => ["a", "b", "c"], reachable: async hosts => hosts,
                appraise: async (_model, host, selection) => {
                  const n = ++attempts;
                  const worker = (h: 1 | 2, gpu: 1 | 3, expiry: number) => ({
                    security: { ...direct, route: id, host: h, gpu }, tls: host, hpke: host,
                    publicBuild: { checkedAt: first, expiresAt: expiry } as any,
                  });
                  if (n === 1) return worker(2, outcome === "runner-up" ? 1 : 3, expiresAt);
                  if (outcome === "runner-up" && n === 2) return worker(2, 3, expiresAt + 10000);
                  if (outcome === "error") throw new Error("unavailable");
                  if (outcome === "expired" || outcome === "runner-up") now = expiresAt;
                  if (outcome === "delayed-timer") {
                    share.deadline = performance.now();
                    return worker(1, 1, expiresAt + 10000);
                  }
                  if (outcome !== "abort" && outcome !== "caller-timeout") budget.abort(new DOMException("local", "TimeoutError"));
                  if (outcome === "abort" || outcome === "both") caller.abort();
                  if (outcome === "caller-timeout") caller.abort(new DOMException("caller", "TimeoutError"));
                  if (outcome === "late") return worker(1, 1, expiresAt + 10000);
                  selection.throwIfAborted();
                  throw Error("selection should have been aborted");
                },
              }, policy, id);
              const expiry = selected.keys.publicBuild.expiresAt;
              return { security: selected.keys.security, transport: transport(id + ":" + expiry) };
            } }, { id: router.route, potential: router, openSession: async () => ({ security: router, transport: transport("router") }) }],
          });
          await integration.initializeCatalog();
          const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
            { signal: caller.signal, apiKey: "synthetic-key", maxRetries: 3 }).result();
          const cancelled = ["abort", "caller-timeout", "both"].includes(outcome);
          assert.equal(result.stopReason, cancelled ? "aborted" : "error", outcome);
          const expected = cancelled ? [] : outcome === "expired" ? (policy === "trust-provider-and-host" ? ["router"] : [])
            : [id + ":" + (outcome === "runner-up" ? expiresAt + 10000 : expiresAt)];
          assert.deepEqual(sent, expected, id + " " + policy + " " + outcome);
          assert.equal(attempts, outcome === "error" || outcome === "runner-up" ? 3 : 2);
        } finally { Date.now = original; }
      }
    }
  }
});

test("an expired route cannot displace a still-valid worker at final ranking", async () => {
  const sent: string[] = [], disposed: string[] = [];
  let expire = false;
  const integration = createTeeProvider({
    id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "trust-provider-and-host",
    parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [],
    openSdkTransport: async () => { throw Error(); },
    routes: [direct, { ...genoa, route: "tinfoil-gateway" }].map(security => ({
      id: security.route, potential: security,
      openSession: async () => {
        if (security !== direct) expire = true;
        return { security, transport: {
          get expiresAt() { return security === direct && expire ? Date.now() : Date.now() + 60000; },
          dispose: () => { disposed.push(security.route); },
          fetch: async () => { sent.push(security.route); return new Response("", { status: 422 }); },
        } };
      },
    })),
  });
  await integration.initializeCatalog();
  await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
    { apiKey: "synthetic-key" }).result();
  assert.deepEqual(sent, ["tinfoil-gateway"]);
  assert.deepEqual(disposed.sort(), ["tinfoil-direct", "tinfoil-gateway"]);
  assert.equal(integration.getReport().routeDecisions?.find(d => d.route === direct.route)?.accepted, false);
});

test("only the final unexpired worker is leased across route boundaries; never reroute after opening", async () => {
  const digest = "a".repeat(64);
  const original = Date.now;
  for (const id of ["tinfoil-direct", "tinfoil-gateway"]) {
    for (const policy of ["trust-provider-and-host", "public-builds-trust-host,egress=metadata"]) {
      for (const outcome of ["immediate", "equal", "unequal", "expired", "cancel", "lost-lease", "bad-model", "ineligible", "expire-on-open", "open-failure", "abort-on-open"]) {
        const start = original(), caller = new AbortController();
        let now = start, ratings = 0;
        Date.now = () => now;
        try {
          const sent: string[] = [], opened: string[] = [], closed: string[] = [];
          const transport = (name: string) => ({
            fetch: async () => { sent.push(name); return new Response(null, { status: 422 }); },
            dispose: () => { closed.push(name); },
          });
          const make = (name: string, host: 1 | 2, ttl: number) => ({
            security: { ...direct, route: id, host, workerGeneration: name === "first" ? "classic" as const : "v3" as const, observed: [name] },
            admission: { model: model.id, profile: "synthetic", authorityPolicyDigest: digest,
              workloadDigest: digest, platformDigest: digest, cvmManifestDigest: digest, imageDigest: digest, configDigest: digest,
              checkedAt: start, expiresAt: start + ttl },
            available: () => outcome !== "lost-lease" || name !== "first" || now === start,
            openTransport: async () => {
              opened.push(name);
              if (outcome === "expire-on-open") now = start + ttl;
              if (outcome === "open-failure") throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
              if (outcome === "abort-on-open") caller.abort();
              return transport(name);
            },
          });
          const first = make("first", outcome === "equal" ? 2 : 1, 10000);
          const other = make("other", 2, 60000);
          const integration = createTeeProvider({
            id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy,
            parseCatalog: () => [model], catalogFetch: async () => Response.json({ data: [model] }), assumptions: [],
            openSdkTransport: async () => { throw Error(); },
            routes: [{ id, potential: first.security,
              appraiseCandidates: async () => outcome === "equal" ? [first, other] : [other, first],
              openSession: async () => { ratings++; return { security: first.security, transport: transport("rating") }; },
            }, { id: "other-route", potential: { ...direct, route: "other-route" }, openSession: async () => {
              if (outcome === "cancel") caller.abort();
              if (outcome === "bad-model") first.admission.model = "different";
              if (outcome === "ineligible") first.security.cpuVerified = false;
              if (outcome !== "immediate" && outcome !== "expire-on-open")
                now += outcome === "expired" ? 60000 : ["unequal", "equal"].includes(outcome) ? 10000 : 1;
              throw new TeeError("TEE_ATTESTATION_REJECTED");
            } }, { id: router.route, potential: router, openSession: async () => ({ security: router, transport: transport("router") }) }],
          });
          await integration.initializeCatalog();
          const catalog = await integration.discoverRatings("synthetic", caller.signal);
          const rating = await catalog.routes[0]!.appraise(model.id, policy, caller.signal);
          assert.equal(rating.security.route, id);
          assert.deepEqual(closed.splice(0), ["rating"]);
          const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
            { apiKey: "synthetic", signal: caller.signal, maxRetries: 4 }).result();
          const fallback = policy === "trust-provider-and-host";
          const failedOpen = ["expire-on-open", "open-failure", "abort-on-open"].includes(outcome);
          const winner = ["cancel", "expired"].includes(outcome) ? [] : [outcome === "immediate" || failedOpen ? "first" : "other"];
          assert.equal(ratings, 1);
          assert.deepEqual(opened, winner, id + " " + outcome);
          assert.deepEqual(sent, outcome === "expired" && fallback ? ["router"] : failedOpen ? [] : winner);
          assert.deepEqual(closed.sort(), [...(outcome === "open-failure" ? [] : winner), ...(fallback && outcome !== "cancel" ? ["router"] : [])].sort());
          if (outcome === "cancel" || outcome === "abort-on-open") { assert.equal(result.stopReason, "aborted"); continue; }
          const decisions = integration.getReport().routeDecisions!;
          assert.equal(decisions.filter(d => d.route === id).length, 1);
          const worker = decisions.find(d => d.route === id)!;
          if (outcome === "expired") assert.equal(worker.accepted, false);
          else if (!failedOpen) {
            assert.ok(worker.picked);
            assert.deepEqual(worker.security?.observed, winner);
            assert.equal(worker.security?.workerGeneration, outcome === "immediate" ? "classic" : "v3");
            assert.equal(worker.security?.host, outcome === "immediate" ? 1 : 2);
          }
        } finally { Date.now = original; }
      }
    }
  }
});

test("lazy alternatives require admission even when shaped like eager sessions", async () => {
  for (const parallelRoutes of [false, true]) {
    for (const mode of ["absent", "undefined", "null", "eager", "changed", "none", "fallback"]) {
      const opened: string[] = [], sent: string[] = [];
      const transport = (name: string) => ({ fetch: async () => {
        sent.push(name);
        return new Response(null, { status: 422 });
      } });
      const now = Date.now(), digest = "a".repeat(64);
      const admission = { model: model.id, profile: "test", authorityPolicyDigest: digest,
        workloadDigest: digest, platformDigest: digest, cvmManifestDigest: digest, imageDigest: digest,
        configDigest: digest, checkedAt: now, expiresAt: now + 60000 };
      const candidate = (security: RouteSecurity, name: string) => ({
        security, admission, available: () => true,
        openTransport: async () => { opened.push(name); return transport(name); },
      });
      const bad: any = candidate(direct, "invalid");
      if (mode === "absent") delete bad.admission;
      else if (mode === "changed") bad.available = () => { bad.admission = undefined; return true; };
      else if (mode === "eager") bad.transport = transport("smuggled");
      else bad.admission = mode === "null" ? null : undefined;
      const alternatives = ["none", "fallback"].includes(mode) ? [bad] : [bad, candidate(genoa, "survivor")];
      const integration = createTeeProvider({
        id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "trust-provider-and-host",
        parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [], parallelRoutes,
        openSdkTransport: async () => { throw Error(); },
        routes: [{ id: direct.route, potential: direct, appraiseCandidates: async () => alternatives,
          openSession: async () => { throw Error("unexpected eager path"); } },
          ...(mode === "fallback" ? [{ id: router.route, potential: router, fallbackFor: direct.route,
            openSession: async () => ({ security: router, transport: transport("legacy") }) }] : [])],
      });
      await integration.initializeCatalog();
      await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
        { apiKey: "synthetic" }).result();
      const expected = mode === "none" || mode === "fallback" ? [] : ["survivor"];
      assert.deepEqual(opened, expected, mode);
      assert.deepEqual(sent, mode === "fallback" ? ["legacy"] : expected, mode);
      assert.equal(integration.getReport().routeDecisions!.find(d => d.route === direct.route)?.accepted, expected.length > 0);
    }
  }
});

test("an expired rated session cannot send a prompt", async () => {
  let sent = false;
  const model: Model<"openai-completions"> = { id: "m", provider: "test", name: "M", api: "openai-completions", baseUrl: "https://test.example/v1", reasoning: false, input: ["text"], contextWindow: 8192, maxTokens: 512, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
  const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "trust-provider-and-host",
    parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [], openSdkTransport: async () => { throw Error(); },
    routes: [{ id: near.route, potential: near, openSession: async () => ({ security: near, transport: { expiresAt: Date.now() - 1,
      fetch: async () => { sent = true; throw Error(); } } }) }],
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
  assert.equal(sent, false);
  assert.equal(result.errorMessage, "TEE_PUBLIC_SESSION_REJECTED");
});

test("unrated legacy SDK dispatch cannot bypass either provider-trusting position", async () => {
  for (const policy of ["trust-provider", "trust-provider-and-host"]) {
    let opened = 0;
    const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy,
      parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [],
      openSdkTransport: async () => { opened++; return { fetch: async () => { throw Error("unrated dispatch"); } }; },
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(opened, 0);
    assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
  }
});

test("inconsistent or malformed actual levels fail closed", () => {
  for (const changed of [ { host: 3, gpu: 1 }, { code: 3, egress: 2 }, { host: 0 }, { gpu: 4 }, { code: 1.5 }, { egress: NaN }, { build: undefined } ]) {
    assert.equal(assessRoute(parsePolicy(), { ...direct, ...changed } as RouteSecurity).accepted, false);
  }
});

test("a mismatched route identity cannot dispatch even when its levels qualify", async () => {
  let sends = 0, disposed = 0;
  const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "trust-provider-and-host",
    parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [], openSdkTransport: async () => { throw Error(); },
    routes: [{ id: router.route, potential: router, openSession: async () => ({ security: { ...router, route: "other" }, transport: { dispose: () => { disposed++; }, fetch: async () => { sends++; throw Error(); } } }) }],
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
  assert.equal(sends, 0); assert.equal(disposed, 1); assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
  assert.match(integration.getReport().routeDecisions![0]!.reason, /different route identity/);
});


test("authenticated rejected worker levels disclose the failing axis through native dispatch", async () => {
  for (const changed of [{ host: 2 as const }, { gpu: 2 as const }]) {
    let sends = 0;
    const security = { ...direct, ...changed };
    const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "public-builds,egress=metadata",
      parseCatalog: () => [model], catalogFetch: async () => Response.json({}), assumptions: [], openSdkTransport: async () => { sends++; throw Error(); },
      routes: [{ id: direct.route, potential: direct, openSession: async () => { throw new RouteRejection(security); } }],
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED"); assert.equal(sends, 0);
    const decision = integration.getReport().routeDecisions![0]!;
    assert.deepEqual(decision.security, security); assert.equal(decision.accepted, false);
    assert.match(decision.reason, new RegExp(Object.keys(changed)[0]!));
  }
});


test("native gateway rejection retains the strongest worker levels and failing axis in status", async () => {
  const hosts = ["genoa-inf1.tinfoil.containers.tinfoil.dev", "current-inf2.tinfoil.containers.tinfoil.dev", "missing-inf3.tinfoil.containers.tinfoil.dev"];
  const gatewayModel = { ...model, id: "glm-5-3" };
  const originalFetch = globalThis.fetch;
  let inference = 0;
  const appraised: string[] = [];
  globalThis.fetch = async input => {
    if (String(input) !== "https://inference-gateway.tinfoil.sh/catalog") {
      inference++;
      throw new Error("A rejected gateway must not receive a prompt.");
    }
    return Response.json({ "glm-5-3": { repo: "tinfoilsh/confidential-glm5-3-nvfp4", hosts } });
  };
  try {
    const integration = createCompiledTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY", policy: "public-builds,egress=metadata",
      parseCatalog: () => [gatewayModel], catalogFetch: async () => Response.json({}), assumptions: [], openSdkTransport: async () => { throw Error("unexpected SDK fallback"); },
      routes: [{ id: "tinfoil-gateway", potential: { ...direct, route: "tinfoil-gateway" },
        openSession: ({ signal, policy }) => openRatedGatewayTransport(signal, "glm-5-3", policy, async (_model, host) => {
          appraised.push(host);
          if (host === hosts[2]) throw new Error("unavailable");
          // Authenticated appraisal output at the same seam as worker-selection tests.
          return { tls: "a".repeat(64), hpke: "b".repeat(64), publicBuild: {} as any,
            security: { ...direct, host: host === hosts[0] ? 2 : 1, gpu: host === hosts[0] ? 1 : 2, observed: [host] } };
        }),
      }],
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(gatewayModel, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
    assert.equal(inference, 0);
    assert.deepEqual(appraised.sort(), [...hosts].sort());
    const report = integration.getReport();
    const rejected = report.routeDecisions!.find(route => route.route === "tinfoil-gateway")!;
    assert.equal(rejected.accepted, false); assert.equal(rejected.picked, false);
    assert.deepEqual(rejected.security, { ...direct, route: "tinfoil-gateway", gpu: 2, observed: [hosts[1]!] });
    assert.match(rejected.reason, /gpu level 2 exceeds gpu=verified/);
    const status = formatProviderReport(report);
    assert.match(status, /tinfoil-gateway: A1 H1 G2 X2 B3 S3/);
    assert.match(status, /gpu level 2 exceeds gpu=verified/);
    assert.equal(status.includes("tinfoil-direct:"), false);
  } finally { globalThis.fetch = originalFetch; }
});
