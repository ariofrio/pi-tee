import assert from "node:assert/strict";
import { sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { runNvidiaVerifier } from "../packages/core/src/nvidia-verifier.js";
import { checkGpuAppraisal, GPU_POLICIES } from "../packages/core/src/gpu-appraisal.js";
import { test } from "node:test";
import { runNrasVerifier } from "../packages/core/src/nras.js";
import { acceptedProbe, changedMode, freshGpuEvidence, GpuEvidenceUnavailable, nearDirectSource, nearGatewaySource, tinfoilGemmaSource } from "../scripts/research/nvidia-evidence.js";
import { collateralOracle } from "../scripts/research/nvidia-collateral.js";
import { parseHopperGpuMode } from "../packages/core/src/gpu-mode.js";
import { claim, nonce, report, verdict } from "./gpu-fixture.js";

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

// A synthetic transcript with a real measurement block and an intentionally
// mismatched request nonce. No NVIDIA identities, keys or captured reports.
function transcript(opaque: number[]) {
  const request = Buffer.alloc(37);
  request.set([0x11, 0xe0, 1, 255]);
  const block = [1, 1, 4, 0, 0, 1, 0, 0];
  return Buffer.concat([request, Buffer.from([0x11, 0x60, 0, 0, 1, block.length, 0, 0, ...block]),
    Buffer.alloc(32), Buffer.from([opaque.length, 0, ...opaque]), Buffer.alloc(96)]);
}
const header = [...Buffer.from("NVDAOD"), 0, 0, 2, 0, 0, 0];
const typed = (id: number, type: number, ...data: number[]) => [id, 0, type, 0, data.length, 0, ...data];
const version = typed(34, 0x86, 0, 2);
const feature = (mode: number) => typed(36, 0x85, mode, 0);
const v2 = (mode: number) => [...header, ...version, ...feature(mode)];
const legacy = [34, 0, 2, 0, 1, 0, 36, 0, 2, 0, 0, 0];
// The SDK's existing count and switch-PDI decoders return InternalError
// for incomplete elements, distinct from the envelope parser's 503.
const misaligned = [
  [...v2(SPT), ...typed(12, 0x84, 1)], [...legacy, 12, 0, 1, 0, 1], [...legacy, 22, 0, 1, 0, 1],
];
const malformed = [
  ...[0, 5, 6, 7, 8, 11].map(i => v2(SPT).map((b, j) => i === j ? b ^ 1 : b)),
  ...[0, 1, 3].map(major => [...header.slice(0, 8), major, 0, 0, 0, ...feature(SPT)]),
  header.slice(0, 11), header, [...header, ...legacy], v2(SPT).slice(12),
  [...header, ...version], [...header, ...typed(34, 0x86, 1, 0), ...feature(SPT)],
  [...header, ...typed(34, 0x85, 0, 2), ...feature(SPT)], [...v2(SPT), ...version],
  [...v2(SPT), ...feature(MPT)], [...v2(SPT), ...feature(SPT)], v2(3),
  ...[0, 5, 0x86, 0x87].map(type => [...header, ...typed(36, type, 0, 0)]),
  ...[[], [0], [0, 1], [1, 0, 0]].map(data => [...header, ...typed(36, 0x85, ...data)]),
  [...header, 36, 0, 0x85, 1, 2, 0, 0, 0], [...v2(SPT), 3], v2(SPT).slice(0, -1),
  [...v2(SPT), ...typed(37, 0x86, 1, 0)], [...v2(SPT), ...typed(6, 0x86, 1)],
  [...v2(SPT), ...typed(255, 0x82, 1)], [...v2(SPT), ...typed(4, 0x82)],
  [...legacy, ...legacy], [34, 0, 2, 0, 2, 0, ...legacy.slice(6)],
];

test("NVDAOD uses the header major and a unique raw device-mode field; never retry another layout", () => {
  for (const [mode, name] of [[SPT, "spt"], [MPT, "mpt"], [PPCIE, "ppcie"]] as const) {
    const item = { ...gpu("BLACKWELL", mode, nonce), evidence: transcript(v2(mode)).toString("base64") };
    assert.equal(parseHopperGpuMode(item.evidence), name);
    assert.equal(changedMode(item).evidence, transcript(v2(mode === MPT ? SPT : MPT)).toString("base64"));
  }
  const compatible = [...header.slice(0, 9), 1, 2, 0, ...feature(SPT)];
  assert.equal(parseHopperGpuMode(transcript(compatible).toString("base64")), "spt");
  assert.equal(parseHopperGpuMode(transcript(legacy).toString("base64")), "spt");
  for (const [index, fields] of [...malformed, ...misaligned].entries())
    assert.throws(() => parseHopperGpuMode(transcript(fields).toString("base64")), /TEE_GPU_MODE_REJECTED/, String(index));
});

test("the same count-dependent mode and signed claim checks apply across opaque versions", () => {
  const item = (mode: number) => ({ arch: "BLACKWELL", evidence: transcript(v2(mode)).toString("base64") });
  const first = gpu("BLACKWELL", MPT, nonce);
  const v4 = { ...claim(1), "x-nvidia-gpu-claims-version": "4.0", "x-nvidia-mismatch-opaque-data-records": null };
  const check = (second: number, claims: unknown[] = [claim(0), v4]) =>
    checkGpuAppraisal(GPU_POLICIES, verdict(claims), [first, item(second)], nonce, 2);
  check(MPT);
  const probe = (claims: unknown) => acceptedProbe({ result_code: 0, claims: [claims] }, nonce,
    { ...first, evidence: item(MPT).evidence }, v4, 2);
  assert.ok(probe(v4));
  assert.equal(probe(claim(1)), false);
  assert.equal(probe({ ...v4, "x-nvidia-mismatch-opaque-data-records": [{ id: 37 }] }), false);
  for (const mode of [SPT, PPCIE]) assert.throws(() => check(mode), /TEE_GPU_MODE_REJECTED/);
  for (const changes of [{ measres: "failure" }, { "x-nvidia-gpu-claims-version": "3.0" },
    { "x-nvidia-mismatch-opaque-data-records": undefined }, { "x-nvidia-mismatch-opaque-data-records": [{ id: 37 }] }])
    assert.throws(() => check(MPT, [claim(0), { ...v4, ...changes }]), /TEE_GPU_POLICY_REJECTED/);
  assert.throws(() => checkGpuAppraisal(GPU_POLICIES, verdict([v4]), [item(MPT)], nonce, 1), /TEE_GPU_MODE_REJECTED/);
});

test("the legacy remote claims path never submits an NVDAOD report", async () => {
  let calls = 0;
  const evidence = [gpu("BLACKWELL", MPT, nonce), { ...gpu("BLACKWELL", MPT, nonce), evidence: transcript(v2(MPT)).toString("base64") }];
  await assert.rejects(runNrasVerifier({ evidence, nonce, signal: AbortSignal.timeout(5000),
    fetch: async () => { calls++; throw Error(); } }), /TEE_GPU_POLICY_REJECTED/);
  assert.equal(calls, 0);
});

test("WASM verifies the original signature, parses both formats, and fails before collateral on synthetic evidence", { timeout: 120000 }, async () => {
  const cert = spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
    "-nodes", "-days", "1", "-subj", "/CN=synthetic", "-keyout", "-", "-out", "-"], { encoding: "utf8" });
  assert.equal(cert.status, 0);
  const privateKey = cert.stdout.match(/-----BEGIN (?:EC )?PRIVATE KEY-----[\s\S]+?-----END (?:EC )?PRIVATE KEY-----/)![0];
  const certificate = Buffer.from(cert.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)![0] + "\n").toString("base64");
  const run = async (fields: number[], damaged = false) => {
    const bytes = transcript(fields);
    sign("sha384", bytes.subarray(0, -96), { key: privateKey, dsaEncoding: "ieee-p1363" }).copy(bytes, bytes.length - 96);
    if (damaged) bytes[bytes.length - 98]! ^= 1;
    const evidence = [{ arch: "HOPPER", nonce, evidence: bytes.toString("base64"), certificate }];
    const checked = await runNvidiaVerifier({ evidence, nonce, signal: AbortSignal.timeout(30000), collateralOrigin: "http://127.0.0.1:1" });
    assert.notEqual(checked.code, 0);
    return JSON.parse(checked.stdout).result_code;
  };
  const driver = [...Buffer.from("595.71.05")], bios = Array(8).fill(0);
  const versions = [...typed(3, 0x86, ...driver), ...typed(6, 0x86, ...bios)];
  // Only a successfully parsed report can reach the nonce comparison (504).
  assert.equal(await run([...legacy, 3, 0, driver.length, 0, ...driver, 6, 0, 8, 0, ...bios]), 504);
  assert.equal(await run([...v2(SPT), ...versions], true), 508);
  assert.equal(await run([...v2(SPT), ...versions]), 504);
  assert.equal(await run([...header, ...versions, ...feature(MPT), ...typed(37, 0x87, 1, 0)]), 504);
  for (const [index, fields] of malformed.entries())
    assert.equal(await run(fields), 503, String(index));
  for (const fields of misaligned) assert.equal(await run(fields), 2);
});

test("changes only the signed mode field, for both SPT and MPT", () => {
  for (const [arch, mode] of [["HOPPER", SPT], ["BLACKWELL", MPT]] as const) {
    const evidence = gpu(arch, mode, nonce);
    assert.deepEqual(changedMode(evidence), gpu(arch, mode === SPT ? MPT : SPT, nonce));
    assert.equal(evidence.evidence, report(mode), "The original evidence is unchanged.");
  }
});
