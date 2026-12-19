import assert from "node:assert/strict";
import { test } from "node:test";
import { Identity } from "ehbp";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { parsePolicy, TeeError } from "pi-tee-core";
import { replicaPicker } from "../packages/tinfoil/dist/replica.js";
import { collectPublicWorkers } from "../packages/tinfoil/dist/public-session.js";
import { openEncryptedGatewayTransport } from "../packages/tinfoil/dist/direct.js";
import { createTinfoilProvider } from "../packages/tinfoil/src/index.js";
import { verifyV3Artifacts } from "../packages/tinfoil/src/v3-artifacts.js";
import { model, policy, project, endpoint, digest, envelope, headers, keys, collect, sequence,
  finalComparison, sealMetadata } from "./fixtures/tinfoil-seal.js";

test("anonymous replica challenges exclude failed labels, not credentials, hosts or cache hints", async () => {
  const nonces: string[] = [], raw: string[] = [];
  let checks = 0;
  const picker = replicaPicker(model, async evidence => {
    const i = checks++;
    assert.equal(evidence.nonce, nonces[i]);
    assert.equal(evidence.raw, raw[i]);
    assert.equal(evidence.model, model);
    if (i < 5) throw new TeeError("TEE_CPU_POLICY_REJECTED");
    return keys();
  }, async (input, init) => {
    const request = new Request(input, init);
    assert.equal(request.method, "GET");
    assert.equal(request.body, null);
    assert.deepEqual([...request.headers], [["x-tinfoil-model", model]]);
    // Bun's Request getter reports "include" even for credentials: "omit".
    assert.equal(init?.credentials, "omit");
    assert.equal(request.redirect, "error");
    const nonce = new URL(request.url).searchParams.get("nonce")!;
    assert.match(nonce, /^[a-f0-9]{64}$/);
    assert.ok(!nonces.includes(nonce));
    const prior = nonces.map((_, i) => "opaque-" + i);
    assert.equal(request.url, endpoint + "?nonce=" + nonce + (prior.length ? "&exclude=" + prior.join(",") : ""));
    const doc = JSON.stringify(envelope(nonce), null, 2);
    nonces.push(nonce); raw.push(doc);
    return new Response(doc, { headers: headers("opaque-" + prior.length) });
  });
  const [best] = await collect(picker);
  assert.equal(checks, 6);
  assert.equal(best?.replica?.seal, "opaque-5");
  assert.equal(best?.host, undefined);
  assert.ok(!JSON.stringify(best?.keys.security).includes("opaque-"));
});

test("bad seal, project, generation, duplicate, challenge or response stops selection before appraisal", async () => {
  for (const change of [
    ...["", "foo.bar", "127.0.0.1", "0x7f000001", "0x", "localhost", "1234", "a:1", "/path", "a,b", "aa, aa", "a b",
      "replica@b", "a?b", "-foo", "foo-", "UPPER", "a".repeat(64), "foo%0a"].map(label => ({ ...headers(label) })),
    { ...headers("ok"), "x-tinfoil-project": project + ", " + project }, { "x-tinfoil-seal": "ok" },
    { ...headers("ok"), "x-tinfoil-project": project + "-other" }, { ...headers("ok"), "x-tinfoil-repo": "tinfoilsh/inference" },
    { ...headers("ok"), "x-tinfoil-model": "other" }, "nonce", "timestamp", "classic", "no-content", "redirect", "oversize",
  ]) {
    let requests = 0, checks = 0;
    const picker = replicaPicker(model, async () => { checks++; return keys(); }, async input => {
      requests++;
      const doc = envelope(new URL(String(input)).searchParams.get("nonce")!);
      if (change === "no-content") return new Response(null, { status: 204, headers: headers("ok") });
      if (change === "redirect") return Response.redirect("https://other.invalid/");
      if (change === "oversize") return new Response(" ".repeat((2 << 20) + 1), { headers: headers("ok") });
      if (change === "nonce") doc.challenge.nonce = "0".repeat(64);
      if (change === "timestamp") Object.assign(doc, { challenge: { timestamp: Date.now() } });
      if (change === "classic") doc.collateral_format = "v2";
      return Response.json(doc, { headers: typeof change === "string" ? headers("ok") : change });
    });
    await assert.rejects(collect(picker), /TEE_/);
    assert.deepEqual([requests, checks], [1, 0]);
  }
  let count = 0;
  await assert.rejects(collect(replicaPicker(model, async () => { count++; throw new TeeError("TEE_CPU_POLICY_REJECTED"); },
    async input => Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("repeat") }))), /TEE_WORKER_DISCOVERY_UNAVAILABLE/);
  assert.equal(count, 1);
});

const relaxed = parsePolicy("public-builds-trust-host,egress=metadata");
test("systemic, ambiguous or unavailable verification stops before another anonymous GET or sealed send", async () => {
  const identity = await Identity.generate();
  const hpke = await identity.getPublicKeyHex();
  const failures = [
    ...["TEE_VERIFIER_PROCESS_REJECTED", "TEE_VERIFIER_ARTIFACT_REJECTED", "TEE_BODY_TOO_LARGE",
      "TEE_PUBLIC_BUILD_REJECTED", "TEE_ENVELOPE_REJECTED", "TEE_GPU_POLICY_REJECTED",
      "TEE_PUBLIC_ARTIFACT_UNAVAILABLE", "TEE_V3_QUALIFICATION_PENDING"].map(code => new TeeError(code)),
    new TypeError("unexpected"), new DOMException("timeout", "TimeoutError"), new Error("TEE_CPU_POLICY_REJECTED"),
    new TeeError("TEE_CPU_POLICY_REJECTED", undefined, { status: 429, class: "rate-limited" }),
  ];
  for (const failure of [...failures, new TeeError("TEE_CPU_POLICY_REJECTED")]) {
    let requests = 0, posts = 0;
    const picker = replicaPicker(model, async () => {
      if (requests === 1) throw failure;
      return keys(1, hpke);
    }, async input => Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!),
      { headers: headers("mock-" + ++requests) }));
    const signal = AbortSignal.timeout(5000);
    const run = async () => {
      const [worker] = await collect(picker, { dispatch: true }, signal);
      const transport = await openEncryptedGatewayTransport(signal, worker!.replica!, worker!.keys, model,
        worker!.keys.publicBuild.expiresAt, async () => { posts++; return new Response(null, { status: 412 }); });
      await transport.fetch(transport.baseUrl + "/chat/completions", { method: "POST", body: JSON.stringify({ model, messages: [] }) });
    };
    await assert.rejects(run());
    // A worker-local failure may continue, but this process cannot send.
    assert.deepEqual([requests, posts], failures.includes(failure) ? [1, 0] : [2, 0], failure.message);
  }
});

test("only a normal helper rejection may identify a worker-local CPU failure", async () => {
  for (const exit of [1, 2]) {
    let picks = 0;
    const source = replicaPicker(model, async evidence => {
      if (++picks === 1) await verifyV3Artifacts({ ...evidence, allowOutdated: false,
        evidenceFetch: async () => assert.fail("no delivery") }, async () => ({ code: exit, stdout: "TEE_CPU_POLICY_REJECTED" }));
      return keys();
    }, async input => Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("mock-" + picks) }));
    if (exit === 1) assert.equal((await collect(source)).length, 1);
    else await assert.rejects(collect(source), /TEE_VERIFIER_PROCESS_REJECTED/);
    assert.equal(picks, exit === 1 ? 2 : 1);
  }
});

test("a fatal second failure is not attributed to an earlier worker rejection", async () => {
  let attempts = 0;
  await assert.rejects(collect(sequence(i => {
    attempts = i;
    throw new TeeError(i === 1 ? "TEE_CPU_POLICY_REJECTED" : "TEE_VERIFIER_PROCESS_REJECTED");
  })), /TEE_VERIFIER_PROCESS_REJECTED/);
  assert.equal(attempts, 2);
});

test("malformed worker ratings never prompt a search for a stronger replica", async () => {
  let attempts = 0;
  await assert.rejects(collect(sequence(i => {
    attempts = i;
    const entry = keys();
    if (i === 1) Object.assign(entry.security, { gpu: undefined });
    return entry;
  })));
  assert.equal(attempts, 1);
});

test("indeterminate GPU evidence stops selection, but authenticated lower levels may yield to stronger ones", async () => {
  for (const gpu of [2, 3] as const) {
    let picks = 0;
    const picker = sequence(i => {
      picks = i;
      const entry = keys();
      if (i === 1) Object.assign(entry.security, { gpu });
      return entry;
    });
    if (gpu === 2) assert.equal((await collect(picker))[0]?.keys.security.gpu, 1);
    else await assert.rejects(collect(picker), /TEE_POLICY_ROUTE_REJECTED/);
    assert.equal(picks, gpu === 2 ? 2 : 1);
  }
});

async function withClock(run: (advance: (ms: number) => void) => Promise<void>) {
  const original = Object.getOwnPropertyDescriptor(performance, "now");
  let now = performance.now();
  Object.defineProperty(performance, "now", { configurable: true, value: () => now });
  try { await run(ms => { now += ms; }); }
  finally {
    if (original) Object.defineProperty(performance, "now", original);
    else Reflect.deleteProperty(performance, "now");
  }
}

test("elapsed replica and route budgets gate fetch, body, verification and subsequent picks even before timers fire", async () => {
  for (const stage of ["fetch", "body", "success", "rejection"]) for (const limit of [120000, 5000]) {
    await withClock(async advance => {
      let gets = 0, verified = 0;
      const signal = AbortSignal.timeout(300000);
      const budget = { signal, deadline: performance.now() + (limit === 5000 ? limit : 250000) };
      const source = replicaPicker(model, async () => {
        verified++;
        if (stage === "success" || stage === "rejection") advance(limit);
        if (stage === "rejection") throw new TeeError("TEE_CPU_POLICY_REJECTED");
        return keys();
      }, async input => {
        const doc = JSON.stringify(envelope(new URL(String(input)).searchParams.get("nonce")!));
        if (stage === "fetch") advance(limit);
        const body = new ReadableStream({ pull(controller) {
          if (stage === "body") advance(limit);
          controller.enqueue(new TextEncoder().encode(doc)); controller.close();
        } });
        return new Response(body, { headers: headers("mock-" + ++gets) });
      });
      await assert.rejects(collect(source, { dispatch: true, budget }, signal), /TEE_/);
      assert.deepEqual([gets, verified, signal.aborted], [1, Number(stage === "success" || stage === "rejection"), false], stage);
    });
  }
});

test("a stalled artifact inspection cannot start delivery after the per-pick cutoff", async () => {
  await withClock(async advance => {
    let gets = 0, deliveries = 0;
    const picker = replicaPicker(model, async evidence => {
      await verifyV3Artifacts({ ...evidence, allowOutdated: false, evidenceFetch: async () => {
        deliveries++;
        throw Error("late delivery");
      } }, async () => {
        advance(120000);
        return { code: 0, stdout: JSON.stringify({ platform: "tdx", variant: "", guestTag: "v1.2.3+gpu", imageDigest: digest,
          configDigest: digest, kernelDigest: digest, igvmDigest: digest, engineCommit: "b".repeat(40), guestCommit: "c".repeat(40) }) };
      });
      return keys();
    }, async input => Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("mock-" + ++gets) }));
    await assert.rejects(collect(picker));
    assert.deepEqual([gets, deliveries], [1, 0]);
  });
});

test("caller deadline invalidates earlier offers and leases, local expiry does not", async () => {
  for (const caller of [true, false]) await withClock(async advance => {
    const signal = AbortSignal.timeout(10000);
    const budget = { signal, deadline: performance.now() + 1000, callerDeadline: performance.now() + 2000 };
    const picker = sequence(i => {
      if (i === 1) return keys(2);
      advance(caller ? 2000 : 1000);
      throw new TeeError("TEE_CPU_POLICY_REJECTED");
    });
    const result = collect(picker, { dispatch: true, budget }, signal, relaxed);
    if (caller) await assert.rejects(result);
    else {
      const [worker] = await result;
      assert.equal(worker!.available(), true);
      advance(1000);
      assert.equal(worker!.available(), false);
      assert.throws(() => worker!.claim());
    }
  });
});

test("pinned selection takes the caller remainder while auto reserves later shares", async () => {
  const original = globalThis.fetch;
  const id = "glm-5-3";
  try {
    for (const route of ["gateway", "auto"] as const) for (const elapsed of [6000, 10000]) await withClock(async advance => {
      let gets = 0, sends = 0, catalogs = 0;
      globalThis.fetch = async input => {
        const url = new URL(String(input));
        if (url.pathname === "/.well-known/tinfoil-proxy") return new Response(null, { status: 404 });
        if (url.pathname === "/catalog") {
          catalogs++;
          advance(elapsed);
          return Response.json({ [id]: { repo: "tinfoilsh/confidential-glm5-3-nvfp4", hosts: ["fixture-inf1.tinfoil.containers.tinfoil.dev"] } });
        }
        if (url.pathname === "/.well-known/tinfoil-attestation") gets++;
        else sends++;
        return new Response(null, { status: 503 });
      };
      const app = createTinfoilProvider({ route, policy: "public-builds,egress=metadata",
        catalogFetch: async () => Response.json({ data: [{ id, type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"],
          context_window: 8192, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 } }] }) });
      await app.initializeCatalog();
      const result = await app.provider.streamSimple(app.provider.getModels()[0]!,
        normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
        { apiKey: "synthetic", timeoutMs: 10000 }).result();
      assert.deepEqual([catalogs, gets, sends], [1, Number(route === "gateway" && elapsed < 10000), 0], route);
      if (elapsed === 10000) assert.equal(result.stopReason, "aborted");
    });
  } finally { globalThis.fetch = original; }
});

test("eight picks maximum; malformed or unavailable delivery never repeats, even after valid offers", async () => {
  let attempts = 0;
  await assert.rejects(collect(sequence(i => { attempts = i; throw new TeeError("TEE_CPU_POLICY_REJECTED"); })), /TEE_CPU_POLICY_REJECTED/);
  assert.equal(attempts, 8);
  let calls = 0;
  const picker = replicaPicker(model, async () => keys(2), async input => {
    if (++calls === 2) return new Response(null, { status: 429 });
    return Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("bounded") });
  });
  const offers = await collect(picker, undefined, undefined, relaxed);
  assert.equal(offers[0]?.replica?.seal, "bounded");
  assert.equal(calls, 2);
  let foreign = 0;
  await assert.rejects(collectPublicWorkers(model, AbortSignal.timeout(10000), {
    discover: async () => sequence(() => { foreign++; return keys(); }),
  }, policy, "tinfoil-direct"), /TEE_ENVELOPE_REJECTED/);
  assert.equal(foreign, 0);
});

test("foreign route, generation or model cannot lend its replica to a gateway dispatch", async () => {
  for (const patch of [{ route: "tinfoil-direct" }, { workerGeneration: "classic" }, { workerGeneration: undefined }]) {
    await assert.rejects(collect(sequence(() => {
      const entry = keys();
      Object.assign(entry.security, patch);
      return entry;
    })), /TEE_ENVELOPE_REJECTED/);
  }
  const foreign = "glm-5-3";
  await assert.rejects(collect(replicaPicker(foreign, async () => keys(), async input =>
    Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), {
      headers: { ...headers("other"), "x-tinfoil-project": "tinfoil-inference/" + foreign },
    }))), /TEE_ENVELOPE_REJECTED/);
});

test("local budget retains only timely alternatives; parent cancellation and expired admissions win", async () => {
  for (const outcome of ["local", "abort", "expires"]) {
    const parent = new AbortController(), local = new AbortController();
    let n = 0;
    const picker = sequence(i => {
      n = i;
      const entry = keys(i === 2 ? 1 : 2);
      if (outcome === "expires") entry.publicBuild.expiresAt = Date.now();
      else if (i === 2) (outcome === "local" ? local : parent).abort();
      return entry;
    });
    const pending = collect(picker, { dispatch: false, budget: { signal: local.signal, deadline: performance.now() + 10000 } }, parent.signal, relaxed);
    if (outcome === "local") {
      const workers = await pending;
      assert.deepEqual(workers.map(w => w.replica?.seal), ["private-1"]);
      assert.equal(workers[0]?.available(), true);
      parent.abort();
      assert.throws(() => workers[0]!.claim());
    } else await assert.rejects(pending, outcome === "abort" ? /abort/i : /TEE_PUBLIC_SESSION_REJECTED/);
    assert.equal(n, outcome === "expires" ? 1 : 2);
  }
});

test("a stalled later response cannot own an earlier worker or outlive cancellation", async () => {
  for (const cancel of [false, true]) {
    const parent = new AbortController(), local = new AbortController();
    let calls = 0;
    const picker = replicaPicker(model, async () => keys(2), async (input, init) => {
      if (++calls === 1) return Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("first") });
      const requestSignal = init!.signal!;
      queueMicrotask(() => (cancel ? parent : local).abort());
      return new Promise((_resolve, reject) => requestSignal.addEventListener("abort", () => reject(requestSignal.reason)));
    });
    const pending = collect(picker, { dispatch: false, budget: { signal: local.signal, deadline: performance.now() + 10000 } }, parent.signal, relaxed);
    if (cancel) await assert.rejects(pending, /abort/i);
    else assert.equal((await pending)[0]?.replica?.seal, "first");
    assert.equal(calls, 2);
  }
});

test("a complete response never publishes a v3 appraisal, even under appraisal=reuse", async () => {
  const reuse = parsePolicy("public-builds,egress=metadata,appraisal=reuse");
  let attempts = 0;
  const start = () => sequence(() => keys(1, String(++attempts).repeat(64)));
  const [first] = await collect(start(), undefined, undefined, reuse);
  first!.claim()(true);
  const [fresh] = await collect(start(), undefined, undefined, reuse);
  assert.equal(attempts, 2);
  assert.notEqual(first!.keys.hpke, fresh!.keys.hpke);
  assert.doesNotMatch(fresh!.keys.security.observed.join(" "), /Reused/);
});

test("a v3 pin cannot claim a classic lease or publish a replica into that lease slot", async () => {
  // Exercise the shared collector with a mixed-generation discovery ID.
  const id = "glm-5-3", reuse = parsePolicy("public-builds,egress=metadata,appraisal=reuse");
  let classic = 0, picks = 0;
  const collect = (replica: boolean, requiredGeneration?: "v3") => collectPublicWorkers(id, AbortSignal.timeout(5000), {
    dispatch: true, requiredGeneration,
    discover: async () => replica ? async () => ({ replica: { seal: "fresh", model: id }, keys: keys(1, String(++picks).repeat(64)) }) : ["classic"],
    reachable: async hosts => hosts,
    appraise: async () => {
      classic++;
      return { ...keys(), security: { ...keys().security, workerGeneration: "classic" as const } };
    },
  }, reuse, "tinfoil-gateway");
  (await collect(false))[0]!.claim()(true);
  const [pinned] = await collect(true, "v3");
  assert.equal(pinned!.replica?.seal, "fresh");
  pinned!.claim()(true);
  const [cached] = await collect(false);
  assert.equal(cached!.host, "classic");
  assert.equal(classic, 1);
  cached!.claim()(false);
  (await collect(true))[0]!.claim()(true);
  const [fresh] = await collect(true);
  assert.equal(picks, 3);
  assert.doesNotMatch(fresh!.keys.security.observed.join(" "), /Reused/);
});

test("even a qualified model and injected wire cannot open a standalone replica transport", async () => {
  const signal = AbortSignal.timeout(5000);
  const id = "inkling-2-small";
  const hpke = await (await Identity.generate()).getPublicKeyHex();
  await assert.rejects(openEncryptedGatewayTransport(signal, "worker-inf1.tinfoil.containers.tinfoil.dev", { hpke }, id,
    Date.now() + 60000, async () => assert.fail("no host fallback")), /TEE_REQUEST_REJECTED/);
  await assert.rejects(openEncryptedGatewayTransport(signal, { model: id, seal: "opaque" }, { hpke }, id,
    Date.now() + 60000, async () => assert.fail("no send")), /TEE_V3_QUALIFICATION_PENDING/);
});

test("standalone comparison picks the strongest still-valid worker but cannot dispatch", () => finalComparison(false));
test("gateway-only seal metadata cannot dial a label or open a standalone transport", () => sealMetadata(false));
