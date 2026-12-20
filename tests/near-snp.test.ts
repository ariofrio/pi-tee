import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { test } from "node:test";
import { createNearCpuVerifier } from "../packages/nearai/src/cpu.js";
import { readFile } from "node:fs/promises";
import { openDirectNearTransport } from "../packages/nearai/src/direct.js";
import { openNearGatewayTransport } from "../packages/nearai/src/gateway.js";
import { decodeDstackSnpAttestation, mrConfigHostData, NearSnpEvidence, parseMrConfig } from "../packages/nearai/src/dstack.js";
import type { AuthenticatedSnpReport } from "../packages/core/src/snp-report.js";
import { authenticated, syntheticSnpReport } from "./snp-fixture.js";

// Synthetic dstack evidence only. The SCALE layout follows dstack's
// LegacyVersionedAttestation::V0 { Attestation { quote: DstackAmdSevSnp(SnpQuote),
// runtime_events, report_data, config } }.
const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
function compact(n: number): number[] {
  if (n < 1 << 6) return [n << 2];
  if (n < 1 << 14) return [((n << 2) | 1) & 0xff, (n << 2) >> 8];
  const v = (n << 2) | 2;
  return [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >>> 24) & 0xff];
}
const vec = (bytes: Uint8Array | number[]) => [...compact(bytes.length), ...bytes];
const text = (value: string) => vec([...Buffer.from(value)]);
const APP_COMPOSE = JSON.stringify({ manifest_version: 2, name: "synthetic", runner: "docker-compose", docker_compose_file: "services: {}" });
function mrConfig(overrides: Record<string, unknown> = {}) {
  const fields: Record<string, unknown> = { app_epoch: 0, app_id: "11".repeat(20), compose_hash: sha256(APP_COMPOSE), instance_id: "22".repeat(20), key_provider: "kms", version: 3, ...overrides };
  return JSON.stringify(Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined).sort(([a], [b]) => a < b ? -1 : 1)));
}
interface Parts { version?: number; tag?: number; report?: Uint8Array; chain?: number[][]; mrConfig?: string | number[]; events?: number[]; reportData?: Uint8Array; config?: string; trailing?: number[] }
function encode(parts: Parts = {}) {
  const reportData = parts.reportData ?? new Uint8Array(64).fill(0xab);
  const bytes = [parts.version ?? 0, parts.tag ?? 3,
    ...vec(parts.report ?? syntheticSnpReport({ reportData })),
    ...compact((parts.chain ?? []).length), ...(parts.chain ?? []).flatMap(item => vec(item)),
    ...(Array.isArray(parts.mrConfig) ? vec(parts.mrConfig) : text(parts.mrConfig ?? mrConfig())),
    ...(parts.events ?? [0]),
    ...reportData,
    ...text(parts.config ?? '{"os_image_hash":"00"}'),
    ...(parts.trailing ?? [])];
  return Buffer.from(bytes).toString("hex");
}

test("dstack V0 SEV-SNP attestations decode to the report, launch config and report data, and nothing else", () => {
  const reportData = randomBytes(64);
  const decoded = decodeDstackSnpAttestation(encode({ reportData }));
  assert.equal(decoded.report.length, 0x4a0);
  assert.deepEqual(Buffer.from(decoded.reportData), reportData);
  assert.equal(decoded.mrConfig, mrConfig());
  // A long config exercises the four-byte compact length.
  assert.equal(decodeDstackSnpAttestation(encode({ config: "x".repeat(20000) })).mrConfig, mrConfig());
  const rejects = (hex: string, name: string) => assert.throws(() => decodeDstackSnpAttestation(hex), /TEE_CPU_POLICY_REJECTED/, name);
  rejects(encode({ tag: 0 }), "dstack TDX quote");
  rejects(encode({ tag: 1 }), "GCP TDX");
  rejects(encode({ tag: 4 }), "Nitro TPM");
  rejects(encode({ version: 1 }), "unknown version");
  rejects("80" + encode().slice(2), "MessagePack V1");
  rejects(encode({ chain: [[1, 2, 3]] }), "supplied certificate chain");
  rejects(encode({ events: [...compact(1), ...text("compose-hash"), ...vec([1, 2])] }), "runtime events");
  rejects(encode({ trailing: [0] }), "trailing bytes");
  rejects(encode().slice(0, -2), "truncated");
  rejects(encode({ report: new Uint8Array(0x49f) }), "short report");
  rejects(encode().toUpperCase(), "uppercase hex");
  rejects(encode() + "0", "odd hex");
  rejects("", "empty");
  rejects("00".repeat(64 * 1024 + 1), "oversized");
  // Non-canonical compact length: 5 encoded in two bytes.
  const canonical = encode({ mrConfig: "{}" });
  const offset = 4 + 4 + 0x4a0 * 2 + 2;
  assert.equal(canonical.slice(offset, offset + 2), "08");
  rejects(canonical.slice(0, offset) + "0900" + canonical.slice(offset + 2), "non-canonical compact");
  rejects(encode({ mrConfig: [0x7b, 0xff, 0x7d] }), "invalid UTF-8 launch configuration");
  // A byte-order mark is part of the hashed document, never stripped.
  const bom = decodeDstackSnpAttestation(encode({ mrConfig: [0xef, 0xbb, 0xbf, ...Buffer.from(mrConfig())] }));
  assert.equal(bom.mrConfig, `\ufeff${mrConfig()}`);
  assert.notEqual(mrConfigHostData(bom.mrConfig), mrConfigHostData(mrConfig()));
  assert.throws(() => parseMrConfig(bom.mrConfig), /TEE_CPU_POLICY_REJECTED/);
});

test("only canonical dstack mr_config v3 documents are admitted, and HOST_DATA is their domain-separated hash", () => {
  const document = mrConfig();
  assert.equal(mrConfigHostData(document), sha256(Buffer.concat([Buffer.from("dstack-mr-config-v3:"), Buffer.from([0]), Buffer.from(document)])));
  assert.deepEqual(parseMrConfig(document), { composeHash: sha256(APP_COMPOSE), keyProvider: "kms", keyProviderId: undefined, appId: "11".repeat(20), instanceId: "22".repeat(20) });
  assert.equal(parseMrConfig(mrConfig({ key_provider_id: "33".repeat(32) })).keyProviderId, "33".repeat(32));
  for (const provider of ["none", "kms", "local", "tpm", "sev-snp", "tdx-seal"]) assert.equal(parseMrConfig(mrConfig({ key_provider: provider })).keyProvider, provider);
  for (const [name, bad] of [
    ["version 2", mrConfig({ version: 2 })],
    ["missing compose hash", mrConfig({ compose_hash: undefined })],
    ["short compose hash", mrConfig({ compose_hash: "ab" })],
    ["uppercase compose hash", mrConfig({ compose_hash: sha256(APP_COMPOSE).toUpperCase() })],
    ["unknown member", mrConfig({ extra: 1 })],
    ["unsorted members", document.replace('{"app_epoch":0,', '{').replace('}', ',"app_epoch":0}')],
    ["whitespace", document.replace(",", ", ")],
    ["duplicate member", document.replace('"version":3', '"version":3,"version":3')],
    ["key provider type", mrConfig({ key_provider: 1 })],
    ["unknown key provider", mrConfig({ key_provider: "unknown" })],
    ["key provider in another case", mrConfig({ key_provider: "KMS" })],
    ["not an object", "[]"],
  ] as const) assert.throws(() => parseMrConfig(bad), /TEE_CPU_POLICY_REJECTED/, name);
});

// A direct report shaped like NEAR's, around synthetic keys and evidence.
type Dstack = (reportData: Buffer) => string | null;
function directReport(nonce: string, options: { spki: string; signing?: ReturnType<typeof ed25519>; dstack?: Dstack; mutate?: (attestation: any) => void }) {
  const signing = options.signing ?? ed25519();
  const reportData = Buffer.concat([createHash("sha256").update(Buffer.concat([signing.public, Buffer.from(options.spki, "hex")])).digest(), Buffer.from(nonce, "hex")]);
  const attestation: any = {
    model_name: "synthetic/model", signing_address: signing.public.toString("hex"), signing_algo: "ed25519", signing_public_key: signing.public.toString("hex"),
    request_nonce: nonce, intel_quote: "", nvidia_payload: null, event_log: [],
    info: { app_id: "11".repeat(20), instance_id: "22".repeat(20), tcb_info: { mrtd: null, rtmr0: null, rtmr1: null, rtmr2: null, rtmr3: null, event_log: [], app_compose: APP_COMPOSE } },
    dstack_attestation: (options.dstack ?? (data => encode({ reportData: data })))(reportData), tls_cert_fingerprint: options.spki,
  };
  if (attestation.dstack_attestation === null) delete attestation.dstack_attestation;
  options.mutate?.(attestation);
  const keyConfig = Buffer.from("0100202ad3e32f47c3dafed97514effebd8f49e46459a5deee715afe57a0b3833fa64000080001000100010003", "hex");
  return { reportData, body: { ...attestation, all_attestations: [attestation], ohttp_key_config: keyConfig.toString("hex"),
    ohttp_attestation: { signing_algo: "ed25519", signing_key: signing.public.toString("hex"), key_config: keyConfig.toString("hex"), signature: sign(null, keyConfig, signing.private).toString("hex") } } };
}
function ed25519() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { public: Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url"), private: privateKey };
}

async function openSynthetic(options: { authenticated?: (reportData: string, hostData: string) => AuthenticatedSnpReport; dstack?: Dstack; mutate?: (attestation: any) => void;
  body?: (nonce: string, spki: string) => unknown; malformed?: boolean; bom?: boolean; raw?: Uint8Array<ArrayBuffer>; hostData?: (input: { hostData: string }) => void }) {
  const spki = randomBytes(32).toString("hex");
  const approvals: string[] = [], requests: string[] = [];
  let reportData = "";
  const channel = {
    async request(request: Request) {
      const url = new URL(request.url);
      requests.push(`${request.method} ${url.pathname} ${request.headers.get("authorization")}`);
      const nonce = url.searchParams.get("nonce")!;
      const built = directReport(nonce, { spki, dstack: options.dstack, mutate: options.mutate });
      reportData = built.reportData.toString("hex");
      const body = options.body?.(nonce, spki) ?? built.body;
      const response = options.raw ? new Response(options.raw) : options.malformed ? new Response(malformedJson(body)) : options.bom ? new Response(bomJson(body)) : Response.json(body);
      return { response, peerSpkiFingerprint: spki };
    },
    fetch: async () => { throw new Error("unexpected fetch"); },
    approve(fingerprint: string) { approvals.push(fingerprint); },
    close() {},
  };
  const kds: string[] = [];
  const transport = openDirectNearTransport("synthetic-key", AbortSignal.timeout(30000), { model: "synthetic/model", hostname: "synthetic.completions.near.ai" }, {
    channel, cpu: {
      collateral: async () => { throw new Error("no TDX evidence here"); },
      snpFetch: (async (input: RequestInfo | URL) => { kds.push(String(input)); return new Response(new Uint8Array([1])); }) as typeof fetch,
      snpVerify: async input => {
        options.hostData?.(input);
        return (options.authenticated ?? ((data, host) => authenticated({ reportData: data, hostData: host })))(Buffer.from(input.report.subarray(0x50, 0x90)).toString("hex"), input.hostData);
      },
    },
  });
  return { transport, approvals, requests, spki, kds, reportData: () => reportData };
}

test("authenticated NEAR SEV-SNP evidence is admitted with the SDK's nonce, key and TLS binding", async () => {
  const hostDatas: string[] = [];
  const opened = await openSynthetic({ hostData: input => hostDatas.push(input.hostData) });
  const transport = await opened.transport;
  try {
    assert.deepEqual(opened.approvals, [opened.spki]);
    assert.deepEqual(hostDatas, [mrConfigHostData(mrConfig())]);
    assert.equal(opened.kds.length, 2);
    assert.deepEqual(opened.requests, ["GET /v1/attestation/report null"]);
    assert.equal(transport.security.host, 1);
    assert.equal(transport.security.code, 3);
    assert.equal(transport.security.evidence?.servingFreshness, "verified");
    assert.equal(transport.security.evidence?.publicClosure, "unsupported");
    assert.equal(transport.security.evidence?.servingInventory, "unsupported");
    for (const line of [
      "Authenticated SEV-SNP 1a/02/01 firmware 1.58 build 10; current TCB bootloader 03, TEE 03, SNP 08, microcode 76, FMC 01; launch TCB bootloader 03, TEE 03, SNP 08, microcode 76, FMC 01.",
      "SEV-SNP host: AMD's ARK-Turin root and KDS collateral are hardware authorities for this route",
      "SEV-SNP: HOST_DATA binds dstack's launch configuration and compose hash in place of RTMR3 replay; no runtime events are attested",
      "SEV-SNP: the launch configuration names key provider kms without an ID, so the KMS identity is not bound",
    ]) assert.ok(transport.security.observed.includes(line), `${line}\n${transport.security.observed.join("\n")}`);
  } finally { transport.dispose?.(); }
});

test("below-floor SEV-SNP firmware rates H2 and binds the KMS identity when the launch config names it", async () => {
  const transport = await (await openSynthetic({
    dstack: reportData => encode({ reportData, mrConfig: mrConfig({ key_provider_id: "33".repeat(32) }) }),
    authenticated: (data, host) => authenticated({ reportData: data, hostData: host, current: [3, 3, 8, 0x70, 1], reported: [3, 3, 8, 0x70, 1], committed: [3, 3, 8, 0x70, 1] }),
  })).transport;
  try {
    assert.equal(transport.security.host, 2);
    assert.ok(transport.security.observed.includes("SEV-SNP firmware is below pi-tee's floors"));
    assert.ok(transport.security.observed.includes(`SEV-SNP: the launch configuration binds key provider kms with ID ${"33".repeat(32)}`), transport.security.observed.join("\n"));
  } finally { transport.dispose?.(); }
});

test("a launch configuration's own key provider is reported, and only kms is described as a KMS", async () => {
  for (const [provider, expected] of [
    ["local", "SEV-SNP: the launch configuration names key provider local with ID ab, not a KMS"],
    ["none", "SEV-SNP: the launch configuration names key provider none with ID ab, not a KMS"],
  ] as const) {
    const transport = await (await openSynthetic({ dstack: reportData => encode({ reportData, mrConfig: mrConfig({ key_provider: provider, key_provider_id: "ab" }) }) })).transport;
    try {
      assert.ok(transport.security.observed.includes(expected), transport.security.observed.join("\n"));
      assert.ok(!transport.security.observed.some(line => /binds key provider kms|KMS identity/.test(line)));
    } finally { transport.dispose?.(); }
  }
  const opened = await openSynthetic({ dstack: reportData => encode({ reportData, mrConfig: mrConfig({ key_provider: "unknown", key_provider_id: "ab" }) }) });
  await assert.rejects(opened.transport);
  assert.deepEqual(opened.approvals, []);
});

test("SEV-SNP evidence fails before approval when hardware, binding or composition do not hold", async () => {
  // Admission failures surface as the SDK's transport error around TEE_CPU_POLICY_REJECTED,
  // hardware and binding failures as its quote or binding errors.
  const admission = /api\.transport_failed.*TEE_CPU_POLICY_REJECTED/;
  const cases: [string, Parameters<typeof openSynthetic>[0], RegExp][] = [
    ["hardware rejection", { authenticated: () => { throw new Error("synthetic AMD rejection"); } }, /quote\.verification_failed.*synthetic AMD rejection/],
    ["REPORT_DATA bound to another nonce, key and TLS key", { dstack: () => encode({ reportData: new Uint8Array(64) }) }, /binding\.nonce_mismatch/],
    ["REPORT_DATA bound to another TLS key", { dstack: reportData => { const other = Buffer.from(reportData); other[0]! ^= 1; return encode({ reportData: other }); } }, /binding\.report_data_mismatch/],
    ["envelope REPORT_DATA differs from the report", { dstack: reportData => encode({ report: syntheticSnpReport({ reportData }), reportData: new Uint8Array(64) }) }, /quote\.verification_failed.*TEE_CPU_POLICY_REJECTED/],
    ["app_compose differs from the launch config", { mutate: attestation => { attestation.info.tcb_info.app_compose += " "; } }, admission],
    ["both an Intel quote and dstack attestation", { mutate: attestation => { attestation.intel_quote = "00".repeat(32); } }, admission],
    ["a TDX event log beside dstack attestation", { mutate: attestation => { attestation.event_log = [{ imr: 3, event_type: 0, digest: "00".repeat(48), event: "", event_payload: "" }]; } }, admission],
    ["TDX measurements beside dstack attestation", { mutate: attestation => { attestation.info.tcb_info.mrtd = "00".repeat(48); } }, admission],
    ["a TDX event log in tcb_info", { mutate: attestation => { attestation.info.tcb_info.event_log = [{}]; } }, admission],
    ["empty dstack attestation", { dstack: () => "" }, admission],
    ["null dstack attestation", { mutate: attestation => { attestation.dstack_attestation = null; } }, admission],
    ["non-string dstack attestation", { mutate: attestation => { attestation.dstack_attestation = 3; } }, admission],
    ["a dstack TDX quote", { dstack: reportData => encode({ reportData, tag: 0 }) }, admission],
    ["a wire quote naming a SNP handle", { dstack: () => null, mutate: attestation => { attestation.intel_quote = "dstack-snp:00000000-0000-0000-0000-000000000000"; } }, /quote\.verification_failed.*TEE_CPU_POLICY_REJECTED/],
    ["serving attestation missing from all_attestations", { body: (nonce, spki) => {
      const built = directReport(nonce, { spki }).body as any;
      return { ...built, all_attestations: [{ ...built.all_attestations[0], dstack_attestation: undefined }] };
    } }, /api\.invalid_response.*all_attestations/],
  ];
  const describe = (error: any): string => error ? `${error.message ?? ""} ${describe(error.cause)}` : "";
  for (const [name, options, expected] of cases) {
    const opened = await openSynthetic(options);
    await assert.rejects(opened.transport, (error: unknown) => expected.test(describe(error)) || assert.fail(`${name}: ${describe(error)}`));
    assert.deepEqual(opened.approvals, [], name);
    assert.deepEqual(opened.requests, ["GET /v1/attestation/report null"], name);
  }
});

test("the CPU verifier answers SNP handles only for evidence the route admitted", async () => {
  const snp = new NearSnpEvidence();
  const ratings: number[] = [];
  const verifier = createNearCpuVerifier({ onRating: rating => ratings.push(rating.host), snp, snpVerify: async input => authenticated({ hostData: input.hostData }),
    snpFetch: (async () => new Response(new Uint8Array([1]))) as typeof fetch });
  await assert.rejects(Promise.resolve(verifier("dstack-snp:unknown")), /TEE_CPU_POLICY_REJECTED/);
  const admitted = snp.admit({ intel_quote: "", event_log: [], info: { tcb_info: { app_compose: APP_COMPOSE } }, dstack_attestation: encode() }) as any;
  assert.match(admitted.intel_quote, /^dstack-snp:/);
  assert.equal(snp.admit({ intel_quote: "", event_log: [], info: { tcb_info: JSON.stringify({ app_compose: APP_COMPOSE }) }, dstack_attestation: encode() }).intel_quote, admitted.intel_quote);
  const result = await verifier(admitted.intel_quote);
  assert.deepEqual(ratings, [1]);
  assert.equal(result.tcbStatus, "UpToDate");
  assert.equal(result.debugEnabled, false);
  assert.equal(Buffer.from(result.mrConfigId).toString("hex"), `01${sha256(APP_COMPOSE)}${"00".repeat(15)}`);
  // The SDK replays the admitted log against this register.
  const [event] = admitted.event_log;
  const digest = createHash("sha384").update(Buffer.concat([Buffer.from([1, 0, 0, 8]), Buffer.from(":compose-hash:"), Buffer.from(sha256(APP_COMPOSE), "hex")])).digest();
  assert.deepEqual({ ...event }, { imr: 3, event_type: 0x08000001, digest: digest.toString("hex"), event: "compose-hash", event_payload: sha256(APP_COMPOSE) });
  assert.equal(Buffer.from(result.rtMr3).toString("hex"), createHash("sha384").update(Buffer.concat([Buffer.alloc(48), digest])).digest("hex"));
  // TDX attestations pass through untouched.
  const tdx = { intel_quote: "00", event_log: [{ imr: 3 }], info: { tcb_info: { app_compose: "{}" } } };
  assert.equal(snp.admit(tdx), tdx);
});

// JSON whose first string value ends in a byte that is not UTF-8; a lenient decoder would replace it.
function bomJson(value: unknown) { return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(value))]); }
function malformedJson(value: unknown) {
  const text = JSON.stringify({ padding: "x", ...(value as object) });
  const at = text.indexOf('"x"') + 2;
  return Buffer.concat([Buffer.from(text.slice(0, at)), Buffer.from([0xff]), Buffer.from(text.slice(at))]);
}

test("reports that are not strict UTF-8 JSON are rejected before the SDK, whatever evidence they carry", async () => {
  const mixed = (attestation: any) => { attestation.intel_quote = "00".repeat(32); };
  const cases: [string, Parameters<typeof openSynthetic>[0]][] = [
    ["mixed serving and listed reports", { malformed: true, mutate: mixed }],
    ["mixed listed report only", { malformed: true, body: (nonce, spki) => {
      const built = directReport(nonce, { spki }).body as any;
      return { ...built, all_attestations: [{ ...built.all_attestations[0], intel_quote: "00".repeat(32) }] };
    } }],
    ["admissible SEV-SNP report", { malformed: true }],
    ["mixed report after a byte-order mark, which the SDK drops", { bom: true, mutate: mixed }],
    ["text that is not JSON", { raw: Buffer.from("not JSON") }],
    ["TDX-only report", { malformed: true, dstack: () => null, mutate: attestation => { attestation.intel_quote = "00".repeat(32); } }],
  ];
  for (const [name, options] of cases) {
    const opened = await openSynthetic(options);
    await assert.rejects(opened.transport, (error: any) => /TEE_CPU_POLICY_REJECTED/.test(`${error?.message} ${error?.cause?.message ?? error?.cause?.code}`) || assert.fail(`${name}: ${error?.message}`));
    assert.deepEqual(opened.approvals, [], name);
  }
});

// The recorded public gateway report (TDX) with a synthetic Intel verifier, and synthetic SEV-SNP model evidence.
async function openGateway(mode: "bad diagnostic" | "normal" | "mixed gateway" | "malformed mixed gateway" | "malformed gateway" | "BOM mixed gateway" | "SNP-only gateway" | "mixed model" | "malformed model" | "BOM malformed model") {
  const fixture = JSON.parse(await readFile("tests/fixtures/near-gateway-attestation.json", "utf8"));
  const gateway = fixture.gateway_attestation;
  const approvals: string[] = [];
  let modelEvidence = 0;
  const channel = {
    async request(request: Request) {
      const nonce = new URL(request.url).searchParams.get("nonce")!;
      gateway.request_nonce = nonce;
      gateway.report_data = gateway.report_data.slice(0, 64) + nonce;
      if (mode === "mixed gateway") gateway.dstack_attestation = encode();
      if (mode === "SNP-only gateway") { gateway.dstack_attestation = encode(); gateway.intel_quote = ""; gateway.event_log = []; }
      if (mode === "malformed mixed gateway" || mode === "BOM mixed gateway") gateway.dstack_attestation = encode();
      if (mode === "BOM mixed gateway") return { response: new Response(bomJson(fixture)), peerSpkiFingerprint: gateway.tls_cert_fingerprint };
      const malformed = mode.startsWith("malformed");
      return { response: malformed ? new Response(malformedJson(fixture)) : Response.json(fixture), peerSpkiFingerprint: gateway.tls_cert_fingerprint };
    },
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(new Request(input, init).url);
      if (url.pathname.startsWith("/v1/model/")) return Response.json({ modelId: "synthetic/model", metadata: { providerType: "vllm", attestationSupported: true } });
      modelEvidence++;
      const nonce = url.searchParams.get("nonce")!;
      const model = directReport(nonce, { spki: "00".repeat(32) }).body.all_attestations[0];
      delete model.tls_cert_fingerprint;
      model.dstack_attestation = encode({ reportData: Buffer.from(model.signing_address + nonce, "hex") });
      if (mode === "mixed model") model.intel_quote = "ab";
      if (mode === "malformed model") return new Response(malformedJson({ model_attestations: [model] }));
      if (mode === "BOM malformed model") return new Response(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), malformedJson({ model_attestations: [model] })]));
      return Response.json({ model_attestations: [mode === "bad diagnostic" ? { ...model, nvidia_payload: {} } : model] });
    }) as typeof fetch,
    approve(fingerprint: string) { approvals.push(fingerprint); },
    close() {},
  };
  const cpu = {
    collateral: async () => ({ tcb_info: '{"tcbEvaluationDataNumber":20}', qe_identity: '{"tcbEvaluationDataNumber":20}' }) as any,
    verify: ((quote: Uint8Array) => ({ status: "UpToDate", advisory_ids: [], report: { asTd10: () => ({
      tdAttributes: new Uint8Array(8), teeTcbSvn: Buffer.from(`030102${"00".repeat(13)}`, "hex"), reportData: Buffer.from(gateway.report_data, "hex"),
      mrConfigId: quote.slice(232, 280), rtMr3: quote.slice(520, 568) }) } })) as any,
    snpFetch: (async () => new Response(new Uint8Array([1]))) as typeof fetch,
    snpVerify: async (input: { report: Uint8Array; hostData: string }) => authenticated({ reportData: Buffer.from(input.report.subarray(0x50, 0x90)).toString("hex"), hostData: input.hostData }),
  };
  return { transport: openNearGatewayTransport("synthetic-key", AbortSignal.timeout(30000), "synthetic/model", { cpu, channel }), approvals, modelEvidence: () => modelEvidence };
}

test("the gateway admits SEV-SNP model evidence but only Intel evidence for itself", async () => {
  const malformed = await (await openGateway("bad diagnostic")).transport;
  try {
    assert.equal(malformed.security.gpu, 3);
    assert.equal(malformed.security.evidence?.devices, "unverified");
  } finally { malformed.dispose?.(); }
  const normal = await openGateway("normal");
  const transport = await normal.transport;
  try {
    assert.equal(normal.approvals.length, 1);
    assert.ok(transport.security.observed.includes("Intel UpToDate"));
    assert.ok(transport.security.observed.some(line => line.startsWith("Authenticated SEV-SNP 1a/02/01")));
  } finally { transport.dispose?.(); }
  // Otherwise admissible model evidence that is not strict UTF-8 JSON fails too.
  for (const mode of ["mixed gateway", "malformed mixed gateway", "malformed gateway", "BOM mixed gateway", "SNP-only gateway", "mixed model", "malformed model", "BOM malformed model"] as const) {
    const opened = await openGateway(mode);
    await assert.rejects(opened.transport, (error: any) => /TEE_CPU_POLICY_REJECTED/.test(`${error?.message} ${error?.cause?.message ?? error?.cause?.code}`) || assert.fail(`${mode}: ${error?.message}`));
    assert.deepEqual(opened.approvals, [], mode);
    if (!mode.endsWith("model")) assert.equal(opened.modelEvidence(), 0, mode);
  }
});
