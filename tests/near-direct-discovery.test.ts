import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { formatProviderReport, TeeError } from "pi-tee-core";
import { createNearProvider } from "../packages/nearai/src/index.js";

const glm = "z-ai/glm-5.3-flash", qwen = "Qwen/Qwen3.6-35B-A3B-FP8";
const raw = (id: string, tools = true) => ({ id, name: id, context_length: 8192, supported_features: tools ? ["tools"] : [], output_modalities: ["text"] });
const context = normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] });
function discovery(models = [raw(glm), raw(qwen)], endpoints = [
  { domain: "glm-5-3-flash.completions.near.ai", models: [glm] },
  { domain: "qwen3-6-35b.completions.near.ai", models: [qwen] },
]): typeof globalThis.fetch {
  return async input => {
    const url = String(input);
    if (url.endsWith("/models")) return Response.json({ data: models });
    if (url.endsWith("/model/list")) return Response.json({ models: models.map(m => ({ modelId: m.id, metadata: { providerType: "vllm", attestationSupported: true, supportedFeatures: m.supported_features } })), total: models.length, offset: 0, limit: 100 });
    if (url === "https://completions.near.ai/endpoints") return Response.json({ endpoints });
    return Response.json({ modelId: decodeURIComponent(url.split("/model/")[1]!), metadata: { providerType: "vllm", attestationSupported: true } });
  };
}

test("a Gateway pin never probes deprecated Direct, even for a registry match", async () => {
  const urls: string[] = [], base = discovery([raw(glm)]);
  const integration = createNearProvider({ route: "gateway", policy: "trust-provider-and-host,host=current",
    catalogFetch: async (input, init) => { urls.push(String(input)); return base(input, init); },
    openSdkTransport: async () => { throw new TeeError("TEE_ATTESTATION_REJECTED"); },
    directSeams: () => { throw Error("unexpected Direct appraisal"); },
  });
  await integration.initializeCatalog();
  assert.deepEqual(urls, ["https://cloud-api.near.ai/v1/models", `https://cloud-api.near.ai/v1/model/${encodeURIComponent(glm)}`]);
  const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
  assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
  assert.deepEqual(integration.getReport().routeDecisions?.map(r => r.route), ["near-gateway"]);
  assert.match(formatProviderReport(integration.getReport()), /Direct.*deprecated.*gateway only/i);
});

test("Direct retirement leaves only an independently qualifying gateway, with no replay", async () => {
  const model = "synthetic/model", domain = "retired.completions.near.ai";
  const base = discovery([raw(model)], [{ domain, models: [model] }]);
  for (const failure of ["registry", "empty", "host"] as const) for (const host of [1, 2] as const) {
    const sends: Request[] = [];
    let probes = 0;
    const integration = createNearProvider({ policy: "trust-provider-and-host,host=current",
      catalogFetch: async (input, init) => {
        if (String(input).endsWith("/endpoints")) {
          if (failure === "registry") return new Response(null, { status: 410 });
          if (failure === "empty") return Response.json({ endpoints: [] });
        }
        return base(input, init);
      },
      directSeams: () => ({ channel: {
        request: async () => { probes++; throw new TeeError("TEE_CONNECTION_FAILED"); },
        fetch: async input => { sends.push(new Request(input)); throw Error(); },
        approve() { assert.fail("No approval on failure"); }, close() {},
      } }),
      openSdkTransport: async () => ({
        security: { route: "near-gateway", provider: "NEAR", cpuVerified: true, code: 3, host, gpu: 3, egress: 3, observed: [] },
        fetch: async (input, init) => {
          sends.push(new Request(input, init));
          return new Response(null, { status: 503 });
        },
      }),
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.equal(probes, failure === "host" ? 1 : 0);
    assert.deepEqual(sends.map(r => r.url), host === 1 ? ["https://cloud-api.near.ai/v1/chat/completions"] : []);
    if (host === 1) assert.match(await sends[0]!.text(), /synthetic prompt/);
    const report = integration.getReport(), status = formatProviderReport(report);
    assert.match(status, failure === "host" ? /retired\.completions\.near\.ai.*skipped.*unreachable/ :
      failure === "registry" ? /Direct discovery unavailable/ : /Direct discovery: 0/);
    assert.match(status, /Direct.*deprecated/i);
    assert.equal(report.routeDecisions?.find(r => r.picked)?.route, host === 1 ? "near-gateway" : undefined);
    if (host === 2) {
      assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
      assert.match(status, /host level 2 exceeds host=current/);
    }
  }
});

test("NEAR direct offers catalog tool models with registry endpoints, excluding orphan and no-tool entries", async () => {
  const noTools = "Qwen/Qwen3-VL-30B-A3B-Instruct";
  const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", catalogFetch: discovery(
    [raw(glm), raw(qwen), raw(noTools, false), raw("no/endpoint")], [
      { domain: "glm-5-3-flash.completions.near.ai", models: [glm] },
      { domain: "qwen3-6-35b.completions.near.ai", models: [qwen] },
      { domain: "orphan.completions.near.ai", models: ["absent/model"] },
      { domain: "vl.completions.near.ai", models: [noTools] },
    ]) });
  await integration.initializeCatalog();
  assert.deepEqual(integration.provider.getModels().map(m => m.id), [glm, qwen]);
});

test("hostile registry hostnames cannot become direct candidates", async () => {
  for (const domain of ["evil.example", "https://qwen.completions.near.ai", "qwen.completions.near.ai:443", "x.qwen.completions.near.ai", "QWEN.completions.near.ai", "qwen.completions.near.ai@evil.example", "qwen.completions.near.ai/path", "qwen.completions.near.ai\n"]) {
    const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", catalogFetch: discovery([raw(qwen)], [{ domain, models: [qwen] }]) });
    await integration.initializeCatalog();
    assert.deepEqual(integration.provider.getModels(), [], JSON.stringify(domain));
  }
});

// External quote-verifier and HTTP seams: real SDK binding/deployment checks,
// real provider policy and native message conversion; no genuine quote signature.
async function evidenceSeams(host = 2, unavailable?: string) {
  const { createHash, generateKeyPairSync, randomBytes, sign } = await import("node:crypto");
  const signing = generateKeyPairSync("ed25519");
  const address = Buffer.from(signing.publicKey.export({ format: "jwk" }).x!, "base64url").toString("hex");
  const hpke = generateKeyPairSync("x25519").publicKey.export({ format: "jwk" });
  const config = Buffer.concat([Buffer.from("010020", "hex"), Buffer.from(hpke.x!, "base64url"), Buffer.from("00080001000100010003", "hex")]);
  const fixture = { signing_address: address, signing_public_key: address, tls_cert_fingerprint: randomBytes(32).toString("hex"),
    ohttp_attestation: { signing_algo: "ed25519", signing_key: address, key_config: config.toString("hex"), signature: sign(null, config, signing.privateKey).toString("hex") } };
  const requested: string[] = [], sends: string[] = [], closed: string[] = [];
  const hash = (algo: string, data: Uint8Array | string) => createHash(algo).update(data).digest();
  const directSeams = (target: { hostname: string; model: string }) => {
    let reportData = new Uint8Array(64);
    return {
      channel: {
        async request(request: Request) {
          requested.push(new URL(request.url).hostname);
          if (target.hostname === unavailable) throw Error("unreachable");
          const nonce = new URL(request.url).searchParams.get("nonce")!;
          reportData = Buffer.concat([hash("sha256", Buffer.concat([Buffer.from(fixture.signing_address, "hex"), Buffer.from(fixture.tls_cert_fingerprint, "hex")])), Buffer.from(nonce, "hex")]);
          const body = { model_name: target.model, signing_algo: "ed25519", signing_address: fixture.signing_address, signing_public_key: fixture.signing_public_key,
            request_nonce: nonce, intel_quote: "00", tls_cert_fingerprint: fixture.tls_cert_fingerprint,
            info: { tcb_info: { app_compose: "{}" } }, event_log: [{ imr: 3, event_type: 0, digest: "00".repeat(48), event: "", event_payload: "" }] };
          return { response: Response.json({ ...body, all_attestations: [body], ohttp_attestation: fixture.ohttp_attestation }), peerSpkiFingerprint: fixture.tls_cert_fingerprint };
        },
        fetch: async () => { sends.push(target.hostname); throw Error("synthetic inference boundary"); },
        approve() {}, close() { closed.push(target.hostname); },
      },
      cpu: {
        collateral: async () => ({ tcb_info: '{"tcbEvaluationDataNumber":20}', qe_identity: '{"tcbEvaluationDataNumber":20}' }) as any,
        verify: () => ({ status: "UpToDate", advisory_ids: [], report: { asTd10: () => ({
          teeTcbSvn: Uint8Array.from([host === 1 ? 3 : 2, 1, 2, ...Array(13).fill(0)]),
          tdAttributes: new Uint8Array(8), reportData, mrConfigId: Buffer.concat([Buffer.from([1]), hash("sha256", "{}"), Buffer.alloc(15)]), rtMr3: hash("sha384", Buffer.alloc(96)),
        }) } }) as any,
      },
    };
  };
  return { directSeams, requested, sends, closed };
}

test("NEAR appraises concurrently, prefers Direct H1 to Gateway H2 and breaks ties in favor of Gateway", async () => {
  const domain = "synthetic.completions.near.ai";
  for (const gatewayHost of [2, 1] as const) {
    const seam = await evidenceSeams(1);
    let gatewayPending = false, overlapped = false, gatewayClosed = 0;
    let approved!: () => void;
    const directReady = new Promise<void>(resolve => { approved = resolve; });
    const integration = createNearProvider({ policy: "trust-provider-and-host,host=outdated-firmware",
      catalogFetch: discovery([raw(glm)], [{ domain, models: [glm] }]),
      directSeams: target => {
        overlapped = gatewayPending;
        const boundary = seam.directSeams(target);
        boundary.channel.approve = () => { setImmediate(approved); };
        return boundary;
      },
      openSdkTransport: async ({ signal }) => {
        gatewayPending = true;
        // Let Direct finish first in the tie case; arrival order cannot decide the winner.
        if (gatewayHost === 1) await Promise.race([directReady, new Promise<void>(resolve => signal.addEventListener("abort", () => resolve(), { once: true }))]);
        else await Promise.resolve();
        gatewayPending = false;
        return {
          security: { route: "near-gateway", provider: "NEAR", cpuVerified: true, code: 3, host: gatewayHost, gpu: 3, egress: 3, observed: [] },
          dispose: () => { gatewayClosed++; },
          fetch: async () => { seam.sends.push("gateway"); throw Error("synthetic inference boundary"); },
        };
      },
    });
    await integration.initializeCatalog();
    await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", timeoutMs: 30000 }).result();
    assert.equal(overlapped, true);
    assert.deepEqual(seam.sends, [gatewayHost === 2 ? domain : "gateway"]);
    assert.deepEqual(seam.closed, [domain]);
    assert.equal(gatewayClosed, 1);
    const decisions = integration.getReport().routeDecisions!;
    assert.equal(decisions.filter(r => r.accepted).length, 2);
    assert.equal(decisions.find(r => r.picked)?.route, gatewayHost === 2 ? "near-direct" : "near-gateway");
  }
});

test("a stalled Gateway closes before Direct H1 dispatches once within the caller deadline", async () => {
  const seam = await evidenceSeams(1);
  const integration = createNearProvider({ policy: "trust-provider-and-host,host=current",
    catalogFetch: discovery([raw(glm)]), directSeams: seam.directSeams,
    gatewaySeams: { channel: {
      request: () => new Promise<never>(() => {}),
      fetch: async () => { seam.sends.push("gateway"); throw Error(); },
      approve() {}, close() { seam.sends.push("gateway closed"); },
    } },
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context,
    { apiKey: "synthetic-key", timeoutMs: 4000 }).result();
  assert.notEqual(result.stopReason, "aborted");
  assert.deepEqual(seam.sends, ["gateway closed", "glm-5-3-flash.completions.near.ai"]);
  assert.equal(seam.closed.length, 1);
  assert.match(formatProviderReport(integration.getReport()), /Gateway appraisal budget exhausted/);
});

test("slow Direct hosts share a budget and close before the qualifying Gateway sends within the caller deadline", async () => {
  const events: string[] = [];
  const hosts = ["slow", "later"].map(name => ({ domain: name + ".completions.near.ai", models: [glm] }));
  const integration = createNearProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: discovery([raw(glm)], hosts),
    directSeams: target => ({ channel: {
      request: async () => { events.push(target.hostname); return new Promise<never>(() => {}); },
      fetch: async () => { events.push("direct send"); throw Error(); },
      approve() {}, close() { events.push("closed"); },
    } }),
    openSdkTransport: async () => {
      events.push("gateway appraisal");
      return {
        security: { route: "near-gateway", provider: "NEAR", cpuVerified: true, code: 3, host: 1, gpu: 3, egress: 3, observed: [] },
        fetch: async () => { events.push("gateway send"); return new Response(null, { status: 503 }); },
      };
    },
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", timeoutMs: 1500 }).result();
  assert.notEqual(result.stopReason, "aborted");
  assert.deepEqual(events, ["gateway appraisal", hosts[0]!.domain, "closed", "gateway send"]);
  assert.match(formatProviderReport(integration.getReport()), /Direct appraisal budget exhausted/);
});

test("cancelling concurrent NEAR appraisal disposes even a late Gateway session without sending", async () => {
  const controller = new AbortController();
  let gatewayClosed = 0, directClosed = 0, sends = 0;
  const integration = createNearProvider({ policy: "trust-provider-and-host", catalogFetch: discovery([raw(glm)]),
    directSeams: () => ({ channel: {
      request: async () => { controller.abort(); throw Error(); },
      fetch: async () => { sends++; throw Error(); },
      approve() {}, close() { directClosed++; },
    } }),
    openSdkTransport: async ({ signal }) => {
      await new Promise<void>(resolve => signal.addEventListener("abort", () => setImmediate(resolve), { once: true }));
      return {
        security: { route: "near-gateway", provider: "NEAR", cpuVerified: true, code: 3, host: 1, gpu: 3, egress: 3, observed: [] },
        fetch: async () => { sends++; throw Error(); }, dispose: () => { gatewayClosed++; },
      };
    },
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", signal: controller.signal }).result();
  assert.equal(result.stopReason, "aborted");
  assert.deepEqual({ sends, gatewayClosed, directClosed }, { sends: 0, gatewayClosed: 1, directClosed: 1 });
});

test("a below-floor direct instance is H2, rejected before prompt by host=current and admitted by outdated-firmware", async () => {
  for (const current of [true, false]) {
    const seam = await evidenceSeams();
    const integration = createNearProvider({ route: "direct", policy: `trust-provider-and-host,host=${current ? "current" : "outdated-firmware"}`, catalogFetch: discovery([raw(qwen)]), ...seam });
    await integration.initializeCatalog();
    await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", timeoutMs: 10000 }).result();
    const decision = integration.getReport().routeDecisions?.find(r => r.route === "near-direct");
    assert.equal(decision?.security?.host, 2);
    assert.equal(decision?.accepted, !current);
    assert.equal(seam.sends.length, current ? 0 : 1);
    const status = formatProviderReport(integration.getReport());
    assert.match(status, /near-direct: A3 H2 G3 X3/);
    assert.match(status, /below pi-tee's floors/);
    if (current) assert.match(status, /host level 2 exceeds host=current/);
  }
});

test("an unreachable registry endpoint is skipped, reported in status, and receives no prompt", async () => {
  const dead = "dead.completions.near.ai", live = "qwen3-6-35b.completions.near.ai";
  for (const hosts of [[dead, live], [dead]]) {
    const seam = await evidenceSeams(1, dead);
    const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host,host=current", catalogFetch: discovery([raw(qwen)], hosts.map(domain => ({ domain, models: [qwen] }))), ...seam });
    await integration.initializeCatalog();
    await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.deepEqual(seam.requested, hosts);
    assert.deepEqual(seam.sends, hosts.length === 2 ? [live] : []);
    assert.ok(seam.closed.includes(dead));
    const status = formatProviderReport(integration.getReport());
    assert.match(status, /dead\.completions\.near\.ai.*skipped.*unreachable/);
    if (hosts.length === 2) assert.match(status, /near-direct: A3 H1 G3 X3/);
  }
});

test("discovery requires matching tool and attestation declarations in both catalog views", async () => {
  for (const detail of [
    { modelId: "other/model", metadata: { attestationSupported: true, providerType: "vllm", supportedFeatures: ["tools"] } },
    { modelId: qwen, metadata: { attestationSupported: false, providerType: "vllm", supportedFeatures: ["tools"] } },
    { modelId: qwen, metadata: { attestationSupported: true, providerType: "vllm", supportedFeatures: [] } },
  ]) {
    const base = discovery([raw(qwen)]);
    const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", catalogFetch: async (input, init) => String(input).endsWith("/model/list") ? Response.json({ models: [detail], offset: 0, total: 1 }) : base(input, init) });
    await integration.initializeCatalog();
    assert.deepEqual(integration.provider.getModels(), []);
  }
});

test("direct evidence for a different model cannot inherit a catalog/registry match", async () => {
  const seam = await evidenceSeams(1);
  const real = seam.directSeams;
  seam.directSeams = target => real({ ...target, model: "other/model" });
  const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", catalogFetch: discovery([raw(qwen)]), ...seam });
  await integration.initializeCatalog();
  await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
  assert.deepEqual(seam.sends, []);
  assert.equal(integration.getReport().routeDecisions?.[0]?.accepted, false);
});

test("a catalog provider label does not exclude a declared tool model with a direct endpoint", async () => {
  const base = discovery([raw(qwen)]);
  const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", catalogFetch: async (input, init) => {
    const response = await base(input, init);
    if (!String(input).includes("/model/")) return response;
    const value = await response.json();
    if (value.models) for (const model of value.models) model.metadata.providerType = "chutes";
    else value.metadata.providerType = "chutes";
    return Response.json(value);
  } });
  await integration.initializeCatalog();
  assert.deepEqual(integration.provider.getModels().map(m => m.id), [qwen]);
});

test("direct availability does not authorize the gateway or survive offline snapshots", async () => {
  const base = discovery([raw(qwen)]);
  const catalogFetch: typeof fetch = async (input, init) => {
    const response = await base(input, init);
    if (!String(input).includes("/model/")) return response;
    const value = await response.json();
    if (value.models) for (const model of value.models) model.metadata.providerType = "chutes";
    else value.metadata.providerType = "chutes";
    return Response.json(value);
  };
  let gatewayOpened = 0;
  const seam = await evidenceSeams(1);
  const online = createNearProvider({ policy: "trust-provider-and-host", catalogFetch, ...seam,
    openSdkTransport: async () => { gatewayOpened++; throw Error("unsupported gateway protocol"); },
  });
  await online.initializeCatalog();
  const model = online.provider.getModels()[0]!;
  assert.equal(online.getDiscoveredModels()[0]?.sdkTransportAvailable, false);
  assert.equal(online.getDiscoveredModels()[0]?.selectable, true);
  assert.doesNotMatch(model.name, /transport unavailable/);
  await online.provider.streamSimple(model, context, { apiKey: "synthetic-key" }).result();
  assert.equal(seam.sends.length, 1);
  assert.equal(gatewayOpened, 0);
  let stored: any;
  await online.provider.refreshModels!({ allowNetwork: false, signal: new AbortController().signal,
    publish: async publication => { if (publication.persist) stored = publication.persist; publication.update?.(); return true; },
  });
  assert.equal(stored.models[0].sdkTransportAvailable, false);
  for (const route of [undefined, "direct", "gateway"] as const) {
    const offline = createNearProvider({ route, policy: "trust-provider-and-host", catalogFetch: async () => { throw Error("offline"); } });
    await offline.provider.refreshModels!({ allowNetwork: false, signal: new AbortController().signal, stored,
      publish: async publication => { publication.update?.(); return true; },
    });
    assert.deepEqual(offline.provider.getModels(), []);
    assert.equal(offline.getDiscoveredModels()[0]?.selectable, false);
  }
});

test("concurrent direct requests retain only their own endpoint skips", async () => {
  const dead = "dead.completions.near.ai", wait = "waiting.completions.near.ai", live = "glm-5-3-flash.completions.near.ai";
  const seam = await evidenceSeams(1, dead);
  let release!: () => void, entered!: () => void;
  const gate = new Promise<void>(done => { release = done; });
  const waiting = new Promise<void>(done => { entered = done; });
  const real = seam.directSeams;
  seam.directSeams = target => {
    const boundary = real(target), request = boundary.channel.request;
    boundary.channel.request = async input => {
      if (target.hostname === wait) { entered(); await gate; }
      return request(input);
    };
    return boundary;
  };
  const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", ...seam,
    catalogFetch: discovery([raw(qwen), raw(glm)], [{ domain: dead, models: [qwen] }, { domain: wait, models: [qwen] }, { domain: live, models: [glm] }]),
  });
  await integration.initializeCatalog();
  const models = integration.provider.getModels();
  const slow = integration.provider.streamSimple(models.find(m => m.id === qwen)!, context, { apiKey: "synthetic-key" }).result();
  await waiting;
  try {
    await integration.provider.streamSimple(models.find(m => m.id === glm)!, context, { apiKey: "synthetic-key" }).result();
    assert.doesNotMatch(formatProviderReport(integration.getReport()), /dead\.completions\.near\.ai/);
  } finally { release(); }
  await slow;
  const report = integration.getReport();
  assert.match(formatProviderReport(report), /dead\.completions\.near\.ai.*skipped/);
  assert.doesNotMatch(report.assumptions.join(" "), /dead\.completions\.near\.ai/);
  assert.match(report.routeDecisions?.[0]?.notes?.join(" ") ?? "", /dead\.completions\.near\.ai/);
});

test("a preflight-blocked request cannot retain an earlier direct endpoint failure", async () => {
  const dead = "dead.completions.near.ai";
  const seam = await evidenceSeams(1, dead);
  const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host", ...seam,
    catalogFetch: discovery([raw(qwen)], [{ domain: dead, models: [qwen] }]),
  });
  await integration.initializeCatalog();
  const model = integration.provider.getModels()[0]!;
  await integration.provider.streamSimple(model, context, { apiKey: "synthetic-key" }).result();
  assert.match(formatProviderReport(integration.getReport()), /dead\.completions\.near\.ai.*skipped/);
  const blocked = await integration.provider.streamSimple({ ...model, id: "absent/model" }, context, { apiKey: "synthetic-key" }).result();
  assert.equal(blocked.errorMessage, "TEE_MODEL_UNAVAILABLE");
  assert.doesNotMatch(formatProviderReport(integration.getReport()), /dead\.completions\.near\.ai/);
  assert.equal(integration.getReport().routeDecisions, undefined);
});

test("status distinguishes wrapped TLS/WebPKI rejection from connection failure without exposing diagnostics", async () => {
  const hostname = "rejected.completions.near.ai";
  for (const code of ["TEE_TLS_KEY_REJECTED", "TEE_CONNECTION_FAILED"] as const) {
    const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host",
      catalogFetch: discovery([raw(qwen)], [{ domain: hostname, models: [qwen] }]),
      directSeams: () => ({ channel: {
        request: async () => { throw new TeeError(code, "sensitive diagnostic must not appear"); },
        fetch: async () => { assert.fail("No inference after channel rejection"); },
        approve() { assert.fail("No approval after channel rejection"); }, close() {},
      } }),
    });
    await integration.initializeCatalog();
    await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    const status = formatProviderReport(integration.getReport());
    assert.match(status, new RegExp(code));
    assert.doesNotMatch(status, /sensitive diagnostic/);
    assert.equal(integration.getReport().routeDecisions?.[0]?.security, undefined);
    if (code === "TEE_TLS_KEY_REJECTED") {
      assert.match(status, /TLS\/WebPKI rejected/);
      assert.doesNotMatch(status, /unreachable/);
    } else assert.match(status, /unreachable/);
  }
});

test("rate-limited and unreachable direct evidence report a fixed cause per endpoint and in the request result", async () => {
  const hostname = "limited.completions.near.ai";
  const cases: [string, () => Promise<{ response: Response; peerSpkiFingerprint?: string }>, RegExp][] = [
    ["HTTP 429 rate-limited", async () => ({ response: new Response("slow down: synthetic prompt", { status: 429 }) }), /evidence rejected/],
    ["connection failed", async () => { throw new TeeError("TEE_CONNECTION_FAILED"); }, /unreachable \(TEE_CONNECTION_FAILED\)/],
  ];
  for (const [cause, request, reason] of cases) {
    const integration = createNearProvider({ route: "direct", policy: "trust-provider-and-host",
      catalogFetch: discovery([raw(qwen)], [{ domain: hostname, models: [qwen] }]),
      directSeams: () => ({ channel: {
        request: request as never, fetch: async () => (await request()).response,
        approve() { assert.fail("No approval after unavailable evidence"); }, close() {},
      } }),
    });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
    const status = formatProviderReport(integration.getReport());
    assert.match(status, new RegExp(`limited\\.completions\\.near\\.ai: skipped \\(${reason.source}; upstream: ${cause}\\)`));
    assert.match(status, new RegExp(`TEE_ATTESTATION_REJECTED \\(upstream: ${cause}\\)`));
    assert.match(status, new RegExp(`Request result: TEE_POLICY_ROUTE_REJECTED \\(upstream: ${cause}\\)`));
    assert.doesNotMatch(status, /slow down|synthetic prompt/);
  }
});

test("a rate-limited gateway attestation reports its status class without the provider's text", async () => {
  const request = async () => ({ response: new Response("slow down: synthetic prompt", { status: 429 }) });
  const integration = createNearProvider({ route: "gateway", policy: "trust-provider-and-host", catalogFetch: discovery([raw(qwen)]),
    gatewaySeams: { channel: { request: request as never, fetch: async () => (await request()).response, approve() { assert.fail("No approval"); }, close() {} } },
  });
  await integration.initializeCatalog();
  const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
  assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
  const status = formatProviderReport(integration.getReport());
  assert.match(status, /TEE_ATTESTATION_REJECTED \(upstream: HTTP 429 rate-limited\)/);
  assert.match(status, /Request result: TEE_POLICY_ROUTE_REJECTED \(upstream: HTTP 429 rate-limited\)/);
  assert.doesNotMatch(status, /slow down|synthetic prompt/);
});
