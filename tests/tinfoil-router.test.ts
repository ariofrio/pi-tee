import assert from "node:assert/strict";
import { test } from "node:test";
import { Identity } from "ehbp";
import { CipherSuite, KDF_HKDF_SHA256, AEAD_AES_256_GCM } from "hpke";
import { KEM_DHKEM_X25519_HKDF_SHA256 } from "@panva/hpke-noble";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { assessRoute, parsePolicy, formatProviderReport, TeeError } from "../packages/core/src/index.js";
import { createTinfoilProvider } from "../packages/tinfoil/src/index.js";
import { appraiseRouter, openRatedRouterTransport, ROUTER_REPO, type RouterSeams } from "../packages/tinfoil/src/router.js";
import { verifyPublicBuildArtifacts } from "../packages/tinfoil/src/public-build.js";

const tls = "c6".repeat(32);
const policy = parsePolicy("trust-provider-and-host");

async function open(router: Identity, request: Request) {
  const enc = Buffer.from(request.headers.get("ehbp-encapsulated-key")!, "hex");
  const recipient = await new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_256_GCM)
    .SetupRecipient(router.getPrivateKey(), enc, { info: new TextEncoder().encode("ehbp request") });
  return JSON.parse(new TextDecoder().decode(await recipient.Open(new Uint8Array(await request.arrayBuffer()).subarray(4))));
}

// Serves a synthetic envelope under each fresh nonce; the verifier seam stands in
// for the bundled helper and records what the route asked it to authenticate.
async function seams(overrides: { repo?: string; hostLevel?: number; machinePolicy?: string } = {}) {
  const router = await Identity.generate();
  const nonces: string[] = [];
  const verified: Parameters<typeof verifyPublicBuildArtifacts>[0][] = [];
  const crypto = Buffer.from(JSON.stringify({ items: [
    { id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: tls },
    { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: await router.getPublicKeyHex() },
  ] })).toString("base64");
  const deps: RouterSeams = {
    evidenceFetch: async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      assert.equal(`${url.origin}${url.pathname}`, "https://inference.tinfoil.sh/.well-known/tinfoil-attestation");
      assert.equal(request.headers.get("authorization"), null, "Evidence requests carry no credentials.");
      nonces.push(url.searchParams.get("nonce")!);
      return Response.json({ challenge: { nonce: nonces.at(-1) }, crypto_material: crypto, device_evidence: "", collateral: [] });
    },
    verifyArtifacts: (async (options: Parameters<typeof verifyPublicBuildArtifacts>[0]) => {
      verified.push(options);
      const now = new Date().toISOString();
      return { repo: overrides.repo ?? ROUTER_REPO, platform: "sev-snp", machinePolicy: overrides.machinePolicy ?? "amd-genoa-prod", hostLevel: overrides.hostLevel ?? 2, tag: "v0.0.155", codeFreshness: now, platformFreshness: now };
    }) as unknown as typeof verifyPublicBuildArtifacts,
  };
  return { router, nonces, verified, deps };
}

test("router appraisal uses a fresh nonce per dispatch and admits only the router release", async () => {
  const { nonces, verified, deps } = await seams();
  const first = await appraiseRouter({ signal: AbortSignal.timeout(10000), policy, ...deps });
  await appraiseRouter({ signal: AbortSignal.timeout(10000), policy, ...deps });
  assert.equal(nonces.length, 2);
  assert.notEqual(nonces[0], nonces[1]);
  assert.ok(nonces.every(nonce => /^[a-f0-9]{64}$/.test(nonce)));
  assert.deepEqual(verified.map(v => [v.nonce, v.repo, v.role, v.allowOutdated]), nonces.map(nonce => [nonce, ROUTER_REPO, "router", true]));
  assert.equal(first.tls, tls);
  assert.match(first.security.observed.join(" "), /amd-genoa-prod/);
  assert.ok(first.expiresAt > Date.now() && first.expiresAt <= Date.now() + 60000);

  for (const [overrides, chosen] of [[{ repo: "tinfoilsh/confidential-gemma4-31b" }, policy], [{ hostLevel: 3 }, policy], [{ machinePolicy: "bad\nlabel-dev" }, policy], [{ hostLevel: 2 }, parsePolicy("trust-provider-and-host,host=current")]] as const) {
    const rejected = await seams(overrides);
    await assert.rejects(appraiseRouter({ signal: AbortSignal.timeout(10000), policy: chosen, ...rejected.deps }), /TEE_/);
  }
});

test("router CPU policy failure reports the attempted check without inventing worker floors", async () => {
  const { assessmentDetails, failureStage, TeeError: CoreError } = await import("pi-tee-core");
  const { deps } = await seams();
  const invalid = await seams({ hostLevel: 3 });
  await assert.rejects(appraiseRouter({ signal: AbortSignal.timeout(10000), policy, ...invalid.deps }),
    error => failureStage(error)?.stage === "cpuPolicy");
  for (const code of ["TEE_CPU_POLICY_REJECTED", "TEE_PUBLIC_ARTIFACT_UNAVAILABLE"]) {
    await assert.rejects(appraiseRouter({ signal: AbortSignal.timeout(10000), policy, ...deps,
      verifyArtifacts: async () => { throw new CoreError(code); } }), error => {
      const cpu = code === "TEE_CPU_POLICY_REJECTED";
      assert.equal(failureStage(error)?.stage, cpu ? "cpuPolicy" : undefined);
      const axes = assessmentDetails(undefined, error);
      assert.equal(axes.H.criteria.cpuPolicy, cpu ? "failed" : "unverified");
      assert.equal(axes.H.criteria.hostFloors, "unverified");
      assert.equal(axes.H.level, null);
      return true;
    });
  }
});

test("dev-labelled router component at H2 never raises the route above H3", async () => {
  const { deps } = await seams({ machinePolicy: "amd-genoa-dev" });
  const { security } = await appraiseRouter({ signal: AbortSignal.timeout(10000), policy, ...deps });
  assert.equal(security.evidence?.componentRelease, "verified");
  assert.equal(security.evidence?.componentFloors, "unverified");
  assert.equal(security.evidence?.servingFreshness, "unsupported");
  assert.match(security.observed.join(" "), /amd-genoa-dev/);
  assert.match(security.observed.join(" "), /H2.*below local floors/);
  assert.equal(assessRoute(policy, security).accepted, true);
  for (const other of ["public-builds,egress=any", "public-builds-trust-host,egress=any", "trust-provider",
    "trust-provider-and-host,host=outdated-firmware", "trust-provider-and-host,code=fixed-private"]) {
    assert.equal(assessRoute(parsePolicy(other), security).accepted, false, other);
  }
});

test("router dispatch is sealed to the attested key and never resent", async () => {
  const { router, deps } = await seams();
  let sends = 0;
  const { security, transport } = await openRatedRouterTransport(AbortSignal.timeout(10000), policy, { ...deps, wireFetch: async (input, init) => {
    sends++;
    const request = new Request(input, init);
    assert.equal(request.url, "https://inference.tinfoil.sh/v1/chat/completions");
    assert.equal(Buffer.from(await request.clone().arrayBuffer()).includes(Buffer.from("synthetic router prompt")), false);
    const body = await open(router, request);
    assert.equal(body.messages[0].content, "synthetic router prompt");
    assert.match(body.cache_salt, /^[a-f0-9]{64}$/);
    // A key rotation surfaces as an error status; it must not trigger re-attestation or a resend.
    return new Response("rotated", { status: 422 });
  } });
  assert.deepEqual([security.route, security.code, security.host, security.gpu, security.egress], ["tinfoil-router", 3, 3, 3, 3]);
  assert.ok(transport.expiresAt && transport.expiresAt > Date.now());
  assert.match(security.observed.join("\n"), /fresh nonce/);
  assert.doesNotMatch(security.observed.join("\n"), /no client nonce|resends once/);
  const request = () => transport.fetch(`${transport.baseUrl}/chat/completions`, {
    method: "POST", headers: { authorization: "Bearer synthetic-key" },
    body: JSON.stringify({ model: "gpt-oss-120b", messages: [{ role: "user", content: "synthetic router prompt" }] }),
  });
  await assert.rejects(request(), /TEE_RESPONSE_REJECTED/);
  await assert.rejects(request(), /TEE_REQUEST_REJECTED/);
  assert.equal(sends, 1);
});

test("auto skips gated workers, budgets classic discovery, and never replays or broadens router policy", async () => {
  const original = globalThis.fetch, timeout = AbortSignal.timeout;
  // Expire only the auto-selection shares, not the caller or discovery
  // deadlines. Keep ample real time for crypto on busy CI runners.
  AbortSignal.timeout = ms => timeout(ms > 10000 && ms < 60000 ? 50 : ms);
  try {
    for (const id of ["gpt-oss-120b", "glm-5-3"]) {
      for (const policy of ["trust-provider-and-host", "public-builds,egress=metadata"] as const) {
        const { deps, nonces } = await seams();
        let discoveries = 0, sends = 0;
        globalThis.fetch = async (_input, init) => {
          discoveries++;
          return new Promise<Response>((_, reject) => init!.signal!.addEventListener("abort", () => reject(init!.signal!.reason), { once: true }));
        };
        const integration = createTinfoilProvider({ policy, router: { ...deps, wireFetch: async () => {
          sends++;
          return new Response("terminal", { status: 422 });
        } }, catalogFetch: async () => Response.json({ data: [{ id, type: "chat", tool_calling: true,
          endpoints: ["/v1/chat/completions"], context_window: 8192, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 1 } }] }) });
        await integration.initializeCatalog();
        const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!,
          normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
          { apiKey: "synthetic-key", timeoutMs: 60000, maxRetries: 3 }).result();
        assert.equal(result.stopReason, "error");
        assert.equal(discoveries, id === "glm-5-3" ? 2 : 0);
        const allowed = policy === "trust-provider-and-host";
        assert.equal(nonces.length, allowed ? 1 : 0);
        assert.equal(sends, allowed ? 1 : 0);
      }
    }
  } finally { globalThis.fetch = original; AbortSignal.timeout = timeout; }
});

test("the router route sends once through the provider without the Tinfoil SDK", async () => {
  const { router, nonces, deps } = await seams({ machinePolicy: "amd-genoa-dev" });
  const attempts: string[] = [];
  const integration = createTinfoilProvider({ policy: "trust-provider-and-host", route: "router", router: { ...deps, wireFetch: async (input, init) => {
    const request = new Request(input, init);
    attempts.push(request.headers.get("authorization") ?? "");
    assert.equal((await open(router, request)).messages.at(-1).content, "synthetic rotation prompt");
    return new Response("rotated", { status: 422 });
  } },
    catalogFetch: async () => Response.json({ data: [{ id: "gpt-oss-120b", name: "Synthetic router", type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"], context_window: 8192, max_tokens: 1024, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 1 } }] }),
  });
  await integration.initializeCatalog();
  const model = integration.provider.getModels()[0]!;
  const result = await integration.provider.streamSimple(model, normalizeContext({ messages: [{ role: "user", content: "synthetic rotation prompt", timestamp: 1 }] }), { apiKey: "synthetic-key", maxRetries: 10 }).result();
  assert.equal(result.stopReason, "error");
  assert.deepEqual(attempts, ["Bearer synthetic-key"]);
  assert.equal(nonces.length, 1);
  const status = formatProviderReport(integration.getReport());
  assert.match(status, /without a resend/);
  assert.match(status, /tinfoil-router: A3 H3 G3 X3[\s\S]*amd-genoa-dev/);
});

test("router evidence, dispatch and connection failures report a fixed cause, never the provider's text", async () => {
  const catalogFetch = async () => Response.json({ data: [{ id: "gpt-oss-120b", name: "Synthetic router", type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"], context_window: 8192, max_tokens: 1024, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 1 } }] });
  const cases: [string, (deps: RouterSeams) => RouterSeams, string, RegExp][] = [
    ["helper", deps => ({ evidenceFetch: deps.evidenceFetch, wireFetch: async () => assert.fail("unverified router") }),
      "TEE_POLICY_ROUTE_REJECTED", /Choice: TEE_ENVELOPE_REJECTED/],
    ["evidence", deps => ({ ...deps, evidenceFetch: async () => new Response("overloaded: synthetic cause prompt", { status: 503 }) }),
      "TEE_POLICY_ROUTE_REJECTED", /TEE_ATTESTATION_REJECTED \(upstream: HTTP 503 upstream unavailable\)[\s\S]*Request result: TEE_POLICY_ROUTE_REJECTED \(upstream: HTTP 503 upstream unavailable\)/],
    ["dispatch", deps => ({ ...deps, wireFetch: async () => new Response("slow down: synthetic cause prompt", { status: 429 }) }),
      "TEE_RESPONSE_REJECTED", /Request result: TEE_RESPONSE_REJECTED \(upstream: HTTP 429 rate-limited\)/],
    ["connection", deps => ({ ...deps, wireFetch: async () => { throw new TeeError("TEE_CONNECTION_FAILED"); } }),
      "TEE_REQUEST_FAILED", /Request result: TEE_REQUEST_FAILED \(upstream: connection failed\)/],
  ];
  for (const [name, change, error, expected] of cases) {
    const { deps } = await seams();
    const integration = createTinfoilProvider({ policy: "trust-provider-and-host", route: "router", router: change(deps), catalogFetch });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, normalizeContext({ messages: [{ role: "user", content: "synthetic cause prompt", timestamp: 1 }] }), { apiKey: "synthetic-key" }).result();
    assert.equal(result.errorMessage, error, name);
    const text = formatProviderReport(integration.getReport());
    assert.match(text, expected, name);
    assert.ok(!text.includes("synthetic cause prompt") && !text.includes("slow down") && !text.includes("overloaded"), text);
  }
});
