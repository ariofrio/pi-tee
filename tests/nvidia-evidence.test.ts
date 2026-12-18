import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptedProbe, changedMode, freshGpuEvidence, GpuEvidenceUnavailable, nearDirectSource, nearGatewaySource, tinfoilGemmaSource } from "../scripts/research/nvidia-evidence.js";
import { collateralOracle } from "../scripts/research/nvidia-collateral.js";
import { parseHopperGpuMode } from "../packages/core/src/gpu-mode.js";
import { claim, nonce, report } from "./gpu-fixture.js";

// Source selection for the live NVIDIA collateral check. Everything here is
// synthetic: the stub stands in for provider endpoints at the fetch seam.
const SPT = 0, MPT = 1, PPCIE = 2;
const TINFOIL_WORKER = "gemma4-31b-inf8-0.tinfoil.containers.tinfoil.dev";
const gpu = (arch: string, mode: number, challenge: string) => ({ arch, certificate: "c3ludGhldGlj", evidence: report(mode), nonce: challenge });
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });

function nearReport(challenge: string, arch: string, mode: number, count = 8, overrides: Record<string, unknown> = {}) {
  const payload = { arch, evidence_list: Array.from({ length: count }, () => gpu(arch, mode, challenge)), nonce: challenge };
  return { request_nonce: challenge, nvidia_payload: JSON.stringify(payload), ...overrides };
}
function tinfoilDelivery(repo = "tinfoilsh/confidential-gemma4-31b") {
  return { models: { "gemma4-31b": { repo, tag: "v0.0.40", enclaves: { [TINFOIL_WORKER]: {} } } } };
}
function tinfoilEnvelope(challenge: string, mode = SPT) {
  const devices = { items: [{ vendor: "nvidia", kind: "gpu", format: "https://tinfoil.sh/format/nvidia-gpu-evidence/v1", evidence: gpu("HOPPER", mode, challenge) }] };
  return { device_evidence: Buffer.from(JSON.stringify(devices)).toString("base64") };
}

/** Routes each request by host; records every URL and its redirect mode. */
function network(routes: Record<string, (url: URL) => Response | Promise<Response>>) {
  const requests: { url: URL; redirect?: RequestRedirect }[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    requests.push({ url, redirect: init?.redirect });
    const route = routes[url.host];
    return route ? route(url) : new Response(null, { status: 404 });
  }) as typeof globalThis.fetch;
  return { fetch, requests, hosts: () => requests.map(request => request.url.host) };
}
const registry = (...domains: string[]) => json({ endpoints: domains.map(domain => ({ domain, models: ["synthetic/model"] })) });
const challengeOf = (url: URL) => url.searchParams.get("nonce")!;

const gateway = "cloud-api.near.ai";
const model = "synthetic/model";
const catalog = () => json({ models: [{ modelId: model, metadata: { providerType: "vllm", attestationSupported: true } }] });

test("NEAR gateway selects one intact nonce-bound model report, never a gateway report or a mix of replicas", async () => {
  const net = network({
    [gateway]: url => {
      if (url.pathname === "/v1/model/list") return catalog();
      const challenge = challengeOf(url);
      const valid = { ...nearReport(challenge, "BLACKWELL", MPT), model_name: model };
      const stale = { ...valid, request_nonce: nonce };
      const other = { ...valid, model_name: "other/model" };
      const malformed = { ...valid, nvidia_payload: "{" };
      return json({ gateway_attestation: valid, model_attestations: [stale, other, malformed, valid, valid] });
    },
  });
  const fixture = await freshGpuEvidence([nearGatewaySource(net.fetch), nearDirectSource(net.fetch)], AbortSignal.timeout(10000));
  assert.equal(fixture.source, "near-gateway");
  assert.deepEqual(net.hosts(), [gateway, gateway]);
  const request = net.requests[1]!;
  assert.equal(request.url.pathname, "/v1/attestation/report");
  assert.equal(request.url.searchParams.get("model"), model);
  assert.equal(request.url.searchParams.get("provider"), "near");
  assert.equal(request.redirect, "error");
  assert.match(fixture.nonce, /^[a-f0-9]{64}$/);
  assert.equal(challengeOf(request.url), fixture.nonce);
  assert.equal(fixture.evidence.length, 8);
  assert.ok(fixture.evidence.every(item => item.nonce === fixture.nonce));
});

test("gateway rejects non-model, mismatched, stale or partial GPU evidence without disclosing it", async () => {
  const net = network({
    [gateway]: url => {
      if (url.pathname === "/v1/model/list") return catalog();
      const challenge = challengeOf(url);
      const valid = { ...nearReport(challenge, "BLACKWELL", MPT), model_name: model };
      const partial = JSON.parse(valid.nvidia_payload);
      partial.evidence_list[7].nonce = nonce;
      return json({ gateway_attestation: valid, model_attestations: [
        { ...valid, model_name: "other/model" }, { ...valid, request_nonce: nonce },
        { ...valid, nvidia_payload: nearReport(nonce, "BLACKWELL", MPT).nvidia_payload },
        { ...valid, nvidia_payload: JSON.stringify(partial) },
      ] });
    },
  });
  await assert.rejects(freshGpuEvidence([nearGatewaySource(net.fetch)], AbortSignal.timeout(10000)), /near-gateway: none of 1 models/);
});

test("falls back from unavailable Tinfoil discovery and NEAR gateway to direct endpoints with a fresh nonce", async () => {
  const net = network({
    "inference.tinfoil.sh": () => json(tinfoilDelivery("")),
    "router-0.tinfoil.sh": () => json(tinfoilDelivery("")),
    [gateway]: url => url.pathname === "/v1/model/list" ? catalog() : new Response(null, { status: 503 }),
    "completions.near.ai": () => registry("blackwell.completions.near.ai"),
    "blackwell.completions.near.ai": url => json(nearReport(challengeOf(url), "BLACKWELL", MPT)),
  });
  const fixture = await freshGpuEvidence([tinfoilGemmaSource(net.fetch), nearGatewaySource(net.fetch), nearDirectSource(net.fetch)], AbortSignal.timeout(10000));
  assert.equal(fixture.source, "near-direct");
  assert.ok(net.hosts().includes(gateway));
  assert.notEqual(fixture.nonce, challengeOf(net.requests.find(({ url }) => url.host === gateway && url.searchParams.has("nonce"))!.url));
  assert.equal(fixture.host, "blackwell.completions.near.ai");
  assert.equal(fixture.evidence.length, 8);
  const request = net.requests.find(({ url }) => url.host === "blackwell.completions.near.ai")!;
  assert.equal(request.url.pathname, "/v1/attestation/report");
  assert.equal(request.url.searchParams.get("include_tls_fingerprint"), "true");
  assert.match(fixture.nonce, /^[a-f0-9]{64}$/);
  assert.equal(challengeOf(request.url), fixture.nonce, "The evidence must answer this run's own challenge.");
  assert.ok(fixture.evidence.every(item => item.nonce === fixture.nonce));
  assert.ok(net.requests.every(({ redirect }) => redirect === "error"));
});

test("prefers a one-GPU Tinfoil worker and does not contact NEAR when Tinfoil supplies admissible evidence", async () => {
  const net = network({
    "inference.tinfoil.sh": () => json(tinfoilDelivery()),
    [TINFOIL_WORKER]: url => json(tinfoilEnvelope(challengeOf(url))),
    "completions.near.ai": () => registry("blackwell.completions.near.ai"),
  });
  const fixture = await freshGpuEvidence([tinfoilGemmaSource(net.fetch), nearGatewaySource(net.fetch), nearDirectSource(net.fetch)], AbortSignal.timeout(10000));
  assert.equal(fixture.source, "tinfoil-gemma");
  assert.equal(fixture.evidence.length, 1);
  assert.equal(parseHopperGpuMode(fixture.evidence[0]!.evidence), "spt");
  assert.ok(!net.hosts().some(host => host.endsWith("near.ai")));
});

test("skips NEAR endpoints whose evidence the shared GPU policy cannot admit or that do not answer this challenge", async () => {
  const net = network({
    "completions.near.ai": () => registry("evil.example.com", "hopper.completions.near.ai", "stale.completions.near.ai", "mixed.completions.near.ai", "late.completions.near.ai"),
    // Eight Hopper GPUs in PPCIe: the shared policy admits one Hopper GPU only.
    "hopper.completions.near.ai": url => json(nearReport(challengeOf(url), "HOPPER", PPCIE)),
    "stale.completions.near.ai": () => json(nearReport("cd".repeat(32), "BLACKWELL", MPT)),
    "mixed.completions.near.ai": url => json(nearReport(challengeOf(url), "BLACKWELL", MPT, 8, { request_nonce: "cd".repeat(32) })),
    "late.completions.near.ai": url => json(nearReport(challengeOf(url), "BLACKWELL", SPT)),
  });
  const error = await freshGpuEvidence([nearDirectSource(net.fetch)], AbortSignal.timeout(10000)).then(() => undefined, error => error);
  assert.ok(error instanceof GpuEvidenceUnavailable);
  assert.ok(!net.hosts().includes("evil.example.com"), "Only registry domains NEAR's direct route accepts are contacted.");
  assert.match(error.message, /near-direct: none of 4 endpoints/);
});

test("reports every source's reason when no fresh evidence is available, distinct from a verifier failure", async () => {
  const net = network({ "completions.near.ai": () => new Response(null, { status: 503 }) });
  const error = await freshGpuEvidence([tinfoilGemmaSource(net.fetch), nearGatewaySource(net.fetch), nearDirectSource(net.fetch)], AbortSignal.timeout(10000)).then(() => undefined, error => error);
  assert.ok(error instanceof GpuEvidenceUnavailable);
  assert.deepEqual(error.attempts.map(attempt => attempt.source), ["tinfoil-gemma", "near-gateway", "near-direct"]);
  assert.match(error.message, /^No fresh GPU evidence source was available/);
  assert.match(error.message, /tinfoil-gemma: TEE_WORKER_DISCOVERY_UNAVAILABLE/);
  assert.match(error.message, /near-gateway: model catalog unavailable/);
  assert.match(error.message, /near-direct: endpoint registry unavailable/);
});

test("rejects a stale payload, a stale device and extra device fields, even with the correct report nonce", async () => {
  for (const mutation of ["payload", "device", "extra"]) {
    const net = network({
      "completions.near.ai": () => registry("worker.completions.near.ai"),
      "worker.completions.near.ai": url => {
        const response = nearReport(challengeOf(url), "BLACKWELL", MPT);
        const payload = JSON.parse(response.nvidia_payload);
        if (mutation === "payload") payload.nonce = nonce;
        if (mutation === "device") payload.evidence_list[7].nonce = nonce;
        if (mutation === "extra") payload.evidence_list[7].extra = true;
        return json({ ...response, nvidia_payload: JSON.stringify(payload) });
      },
    });
    await assert.rejects(freshGpuEvidence([nearDirectSource(net.fetch)], AbortSignal.timeout(10000)), GpuEvidenceUnavailable);
  }
});

test("an overall deadline before discovery is an evidence failure, not a verifier failure", async () => {
  await assert.rejects(freshGpuEvidence([nearDirectSource(network({}).fetch)], AbortSignal.abort()), GpuEvidenceUnavailable);
});

test("the collateral relay mutates Hopper and Blackwell driver RIMs, not VBIOS", async () => {
  const xml = "<SoftwareIdentity><ds:Signature Id='test'><ds:X509Data></ds:X509Data></ds:Signature></SoftwareIdentity>";
  const upstream = (async () => json({ rim: Buffer.from(xml).toString("base64") })) as typeof globalThis.fetch;
  const relay = await collateralOracle("rim-signature-extra-keyinfo", upstream);
  try {
    for (const id of ["NV_GPU_DRIVER_GH100_test", "NV_GPU_CC_DRIVER_GB100_test", "NV_GPU_VBIOS_test"]) {
      const response = await fetch(relay.origin + "/v1/rim/" + id);
      const body = await response.json() as { rim: string };
      assert.equal(Buffer.from(body.rim, "base64").toString().includes("<ds:KeyName>"), id.includes("DRIVER"));
    }
    assert.deepEqual(relay.observations(), { mutations: 2, deliveries: 3, failures: 0 });
  } finally { await relay.close(); }
});

test("a single-device collateral probe must reproduce the authenticated device, count-dependent mode and claim checks", () => {
  const evidence = gpu("BLACKWELL", MPT, nonce);
  const reference = claim(0);
  const check = (device: unknown, count = 8) => acceptedProbe({ result_code: 0, claims: [device] }, nonce, evidence, reference, count);
  assert.ok(check(reference));
  assert.equal(check({ ...reference, eat_nonce: "cd".repeat(32) }), false);
  assert.equal(check({ ...reference, "x-nvidia-gpu-driver-rim-cert-chain": {
    ...reference["x-nvidia-gpu-driver-rim-cert-chain"], "x-nvidia-cert-ocsp-status": "revoked",
  } }), false);
  assert.equal(check(claim(1)), false);
  assert.equal(check(reference, 1), false);
  assert.equal(check({ ...reference, hwmodel: "GB100 A01 GSP BROM" }), false);
  assert.equal(check({ ...reference, "x-nvidia-gpu-driver-version": "570.00.00" }), false);
  assert.equal(check({ ...reference, "x-nvidia-gpu-vbios-rim-signature-verified": false }), false);
  assert.equal(check({ ...reference, "x-nvidia-gpu-driver-rim-cert-chain": {} }), false);
});

test("changes only the signed mode field, for both SPT and MPT", () => {
  for (const [arch, mode] of [["HOPPER", SPT], ["BLACKWELL", MPT]] as const) {
    const evidence = gpu(arch, mode, nonce);
    assert.deepEqual(changedMode(evidence), gpu(arch, mode === SPT ? MPT : SPT, nonce));
    assert.equal(evidence.evidence, report(mode), "The original evidence is unchanged.");
  }
});
