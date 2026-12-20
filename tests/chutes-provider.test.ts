import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { createHash, sign, X509Certificate } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { normalizeContext, Type } from "@earendil-works/pi-ai/compat";
import type { Collateral, VerifiedReport } from "@phala/dcap-qvl";
import { createChutesProvider } from "../packages/chutes/src/index.js";
import { retryAfterMs } from "../packages/chutes/src/transport.js";
import { hasDuplicateMembers } from "../packages/chutes/src/evidence.js";
import { formatProviderReport } from "../packages/core/src/status.js";
import { acceptRequest, serverStream } from "./chutes-crypto-fixture.js";

const modelId = "test/Chat-TEE";
const chute = "08901219-159f-55a7-87cf-9d0d02744668";
const instance = "d91710da-1c0e-450a-aaee-8b925783d233";
const otherInstance = "5c0d3a8e-7f61-4b2a-9e45-0c6f1d2b8a93";
const otherChute = "b7b1b4f3-284f-52f6-99c1-65097fab1ad5";
const configId = "launch-config-1";
const raw = { id: modelId, chute_id: chute, confidential_compute: true, context_length: 8192, max_output_length: 1024, supported_features: ["tools", "reasoning"] };
const context = normalizeContext({ messages: [{ role: "user", content: "private-prompt-π", timestamp: 1 }] });

async function fixture(fault?: string, model = raw) {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/chutes-"));
  assert.equal(spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=chutes-synthetic", "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem")], { stdio: "ignore" }).status, 0);
  const cert = new X509Certificate(await readFile(join(dir, "cert.pem")));
  const signingKey = await readFile(join(dir, "key.pem"));
  const server = ml_kem768.keygen();
  const publicKey = Buffer.from(server.publicKey).toString("base64");
  const hops: Request[] = [];
  let opened: any;
  let cancelled = false;
  let chuteEvidenceCalls = 0;
  let instanceEvidenceCalls = 0;
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    hops.push(request.clone());
    const url = new URL(request.url);
    if (url.pathname === "/v1/models") return Response.json({ data: [model] });
    if (url.pathname === `/e2e/instances/${chute}`) return Response.json({ nonce_expires_in: fault === "stale" ? 0 : 55,
      instances: [{ instance_id: instance, e2e_pubkey: publicKey, nonces: ["single-use-invocation-token"], config_id: fault === "v16-other-config" ? "launch-config-2" : configId },
        ...fault === "rate-two-instances" ? [{ instance_id: otherInstance, e2e_pubkey: publicKey, nonces: ["other-invocation-token"] }] : []] });
    // The single-instance route answers 429 when the account's evidence budget is spent.
    if (url.pathname.endsWith("/evidence") && url.pathname.startsWith("/instances/") && fault?.startsWith("rate-")
      && (instanceEvidenceCalls++ === 0 || fault !== "rate-1")) {
      const retryAfter = { "rate-1": "1", "rate-twice": "1", "rate-long": "120", "rate-two-instances": "120", "rate-date": new Date(Date.now() + 120000).toUTCString(),
        "rate-zeros": "0000120", "rate-negative": "-1", "rate-huge": "9".repeat(30), "rate-iso": new Date(Date.now() + 120000).toISOString() }[fault];
      return new Response("Rate limit exceeded: private-prompt-π", { status: 429, headers: retryAfter ? { "retry-after": retryAfter } : {} });
    }
    // Chutes serves a chute's all-instance evidence to each caller at most once a minute.
    if (url.pathname === `/chutes/${chute}/evidence` && chuteEvidenceCalls++ > 0) return new Response("Rate limit exceeded.", { status: 429, headers: { "retry-after": "52" } });
    if (url.pathname === `/chutes/${chute}/evidence` || url.pathname === `/instances/${instance}/evidence`) {
      const single = url.pathname.startsWith("/instances/");
      if (fault === "evidence-400") return new Response("Instances requires chutes_version >= 0.6.0; private-prompt-π", { status: 400 });
      const nonce = url.searchParams.get("nonce")!;
      const quote = Buffer.alloc(636);
      quote.writeUInt16LE(4, 0); quote.writeUInt32LE(0x81, 4);
      Buffer.from("939a7233f79c4ca9940a0db3957f0607", "hex").copy(quote, 12);
      Buffer.from(fault === "floor" ? "020102" : "030102", "hex").copy(quote, 48);
      Buffer.from("0000001000000000", "hex").copy(quote, 168);
      // VM image 1.6.0 binds the workload and the exact GPU/NVSwitch evidence strings with the nonce and key.
      const v16 = fault?.startsWith("v16-") || fault === "v16";
      const sha = (value: string | Buffer) => createHash("sha256").update(value).digest();
      const n = sha((fault === "nonce" ? "00".repeat(32) : nonce) + publicKey);
      const workload = { image_digest: `sha256:${"ab".repeat(32)}`, chute_id: fault === "v16-other-chute" ? otherChute : chute, config_id: configId };
      const gpuRaw = '[{"arch": "HOPPER", "evidence": "synthetic-gpu"}]';
      const switchRaw = "[]";
      const bound = sha(Buffer.concat([n, Buffer.from("ab".repeat(32), "hex"), sha(workload.chute_id), sha(workload.config_id), sha(gpuRaw), sha(switchRaw)]));
      ((v16 && fault !== "v16-legacy-report") || fault === "legacy-bound-report" ? bound : n).copy(quote, 568);
      createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest().copy(quote, 600);
      if (fault === "key") quote[568] = quote[568]! ^ 1;
      const quoted = quote.toString("base64");
      // sek8s 1.5.0 signs the quote as `quote` on every platform; earlier guests signed it as `tdx_quote`.
      const other = Buffer.from(quote.map((byte, index) => index === quote.length - 1 ? byte ^ 1 : byte)).toString("base64");
      const signedQuote = fault === "legacy-signed-quote" ? { tdx_quote: quoted } : fault === "signed-quote" ? { quote: other }
        : fault === "both-signed-quotes" ? { quote: quoted, tdx_quote: other } : fault === "no-signed-quote" ? {} : { quote: quoted };
      const signedEvidence = !v16 ? { ...signedQuote, nvtrust_evidence: "[]", ...fault === "legacy-gpu-evidence-body" ? { gpu_evidence: "[]" } : {} }
        : { ...fault === "v16-tdx-quote" ? { tdx_quote: quoted } : signedQuote,
          ...fault === "v16-nvtrust-body" ? { nvtrust_evidence: gpuRaw } : { gpu_evidence: fault === "v16-raw-mismatch" ? "[]" : gpuRaw },
          ...fault === "v16-both-gpu-fields" ? { nvtrust_evidence: gpuRaw } : {},
          nvswitch_evidence: switchRaw, workload: fault === "v16-signed-workload" ? { ...workload, config_id: "launch-config-2" } : workload };
      // A duplicate member that JSON.parse would silently drop in favour of the last one.
      const signedText = JSON.stringify({ nonce, evidence: signedEvidence });
      const body = Buffer.from(fault === "dup-quote" || fault === "v16-dup-quote" ? signedText.replace('"evidence":{', `"evidence":{"quote":"${other}",`)
        : fault === "dup-nonce" ? signedText.replace('{"nonce":', `{"nonce":"${"00".repeat(32)}","nonce":`) : signedText);
      const entry = { instance_id: fault === "outside" ? "unverified-recipient" : single ? null : instance, tee_type: "tdx", quote: quoted,
        certificate: cert.raw.toString("base64"), signature: sign("sha256", body, signingKey).toString("base64"), attested_body: body.toString("base64"),
        ...v16 ? { workload, gpu_evidence: fault === "v16-parsed-gpus" ? [] : JSON.parse(gpuRaw), gpu_evidence_raw: gpuRaw, nvswitch_evidence_raw: switchRaw }
          : { workload: null, gpu_evidence: [], gpu_evidence_raw: "[]", nvswitch_evidence_raw: null } };
      return Response.json(single ? entry : { evidence: [entry] });
    }
    assert.equal(url.href, "https://api.chutes.ai/e2e/invoke");
    assert.equal(request.headers.get("authorization"), "Bearer synthetic-key");
    assert.equal(request.headers.get("x-instance-id"), instance);
    assert.equal(request.headers.get("x-e2e-nonce"), "single-use-invocation-token");
    const blob = new Uint8Array(await request.arrayBuffer());
    for (const marker of ["private-prompt", "private-tool", "private-reasoning"]) {
      assert.equal(Buffer.from(blob).includes(Buffer.from(marker)), false);
      assert.equal([...request.headers].some(([, value]) => value.includes(marker)), false);
    }
    opened = acceptRequest(blob, server.secretKey);
    if (fault === "invoke") return new Response(null, { status: 403 });
    if (fault === "invoke-429") return new Response("rate limited: private-prompt-π", { status: 429 });
    if (fault === "stall") {
      const response = serverStream(opened.e2e_response_pk, ['data: {"id":"c1","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'], "truncated");
      const bytes = new TextEncoder().encode(await response.text());
      return new Response(new ReadableStream({ start(controller) { controller.enqueue(bytes); }, cancel() { cancelled = true; } }), { headers: response.headers });
    }
    return serverStream(opened.e2e_response_pk, ['data: {"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"checked","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\n'],
      fault === "late-after-done" || fault === "late-close" ? fault : undefined);
  };
  const cpu = {
    collateral: async () => ({ tcb_info: '{"tcbEvaluationDataNumber":20}', qe_identity: '{"tcbEvaluationDataNumber":20}' }) as Collateral,
    verify: (quote: Uint8Array) => ({ status: "UpToDate", report: { asTd10: () => ({
      teeTcbSvn: quote.subarray(48, 64), tdAttributes: quote.subarray(168, 176), reportData: quote.subarray(568, 632),
    }) } }) as unknown as VerifiedReport,
  };
  return { fetch, cpu, hops, opened: () => opened, cancelled: () => cancelled, remove: () => rm(dir, { recursive: true, force: true }) };
}

test("native Chutes dispatch seals prompt, tools and reasoning before the unattested API hop", async () => {
  const f = await fixture();
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const model = integration.provider.getModels()[0]!;
    const toolContext = normalizeContext({ messages: context.messages, tools: [{ name: "private-tool", description: "private-tool-description", parameters: Type.Object({ value: Type.String() }) }] });
    const result = await integration.provider.streamSimple(model, toolContext, { apiKey: "synthetic-key",
      onPayload: body => ({ ...(body as object), reasoning: { effort: "private-reasoning" } }),
    }).result();
    assert.equal(result.stopReason, "stop", JSON.stringify({ error: result.errorMessage, opened: !!f.opened(), posts: f.hops.filter(r => r.method === "POST").length }));
    assert.ok(f.opened().messages.some((m: any) => m.content === "private-prompt-π"));
    assert.equal(f.opened().tools[0].function.name, "private-tool");
    assert.equal(f.hops.filter(r => r.method === "POST").length, 1);
    for (const hop of f.hops.filter(r => r.method === "GET")) {
      assert.equal(hop.body, null);
      assert.ok(!hop.url.includes("private-"));
      assert.ok([...hop.headers].every(([, value]) => !value.includes("private-")));
      assert.equal(hop.headers.has("authorization"), new URL(hop.url).pathname !== "/v1/models");
    }
    const levels = integration.getReport().routeDecisions![0]!.security!;
    assert.deepEqual([levels.code, levels.host, levels.gpu, levels.egress], [3, 1, 3, 3]);
    assert.equal(levels.evidence?.deviceCommitment, "unverified");
    assert.equal(levels.evidence?.devices, "unsupported");
    assert.ok(integration.getReport().assumptions.some(s => s.includes("X-E2E-Nonce")));
  } finally { await f.remove(); }
});

test("consecutive Chutes requests each authenticate fresh single-instance evidence despite the chute-wide evidence limit", async () => {
  const f = await fixture();
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const model = integration.provider.getModels()[0]!;
    for (let call = 0; call < 3; call++) {
      const result = await integration.provider.streamSimple(model, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.stopReason, "stop", `call ${call}: ${result.errorMessage}`);
      assert.equal(integration.getReport().routeDecisions![0]!.security!.host, 1);
    }
    const evidence = f.hops.filter(r => new URL(r.url).pathname.endsWith("/evidence"));
    assert.deepEqual(evidence.map(r => new URL(r.url).pathname), Array(3).fill(`/instances/${instance}/evidence`));
    assert.equal(new Set(evidence.map(r => new URL(r.url).searchParams.get("nonce"))).size, 3);
    assert.equal(f.hops.filter(r => r.method === "POST").length, 3);
  } finally { await f.remove(); }
});

test("a rate-limited single-instance evidence request waits once for a Retry-After that fits before the invocation tokens expire", async () => {
  const f = await fixture("rate-1");
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const started = Date.now();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.equal(result.stopReason, "stop", result.errorMessage);
    assert.ok(Date.now() - started >= 1000);
    assert.ok(integration.getReport().routeDecisions![0]!.security!.observed.some(line => line.startsWith("Waited 1 s for Chutes' evidence rate limit")));
    const evidence = f.hops.filter(r => new URL(r.url).pathname.endsWith("/evidence"));
    assert.equal(evidence.length, 2);
    assert.notEqual(new URL(evidence[0]!.url).searchParams.get("nonce"), new URL(evidence[1]!.url).searchParams.get("nonce"));
  } finally { await f.remove(); }
});

test("Retry-After is delta-seconds or an HTTP-date and nothing else", () => {
  const now = Date.UTC(1994, 10, 6, 8, 49, 0);
  for (const [value, expected] of [
    ["120", 120000], ["0000120", 120000], ["0", 0], [" 5 ", 5000],
    ["Sun, 06 Nov 1994 08:49:37 GMT", 37000], ["Sunday, 06-Nov-94 08:49:37 GMT", 37000], ["Sun Nov  6 08:49:37 1994", 37000],
    ["Sun, 06 Nov 1994 08:48:00 GMT", 0],
    ["-1", undefined], ["1.5", undefined], ["+5", undefined], ["1e3", undefined], ["", undefined], [null, undefined],
    ["9".repeat(30), undefined], ["9007199254740993", undefined],
    ["1994-11-06T08:49:37Z", undefined], ["Sun, 06 Nov 1994 08:49:37 +0000", undefined], ["Sun, 31 Feb 1994 08:49:37 GMT", undefined],
    ["Mon, 06 Nov 1994 08:49:37 GMT", undefined], ["Sun, 06 Nov 1994 24:00:00 GMT", undefined], ["tomorrow", undefined],
  ] as const) assert.equal(retryAfterMs(value, now), expected, String(value));
});

test("a long, missing or repeated Retry-After ends selection with the rate-limited rejection and tries no other instance", async () => {
  for (const [fault, attempts] of [["rate-long", 1], ["rate-date", 1], ["rate-none", 1], ["rate-twice", 2], ["rate-two-instances", 1],
    ["rate-zeros", 1], ["rate-negative", 1], ["rate-huge", 1], ["rate-iso", 1]] as const) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const started = Date.now();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED", fault);
      assert.ok(Date.now() - started < 5000, fault);
      assert.equal(f.hops.filter(r => new URL(r.url).pathname.endsWith("/evidence")).length, attempts, fault);
      assert.equal(f.hops.some(r => r.method === "POST"), false, fault);
      const text = formatProviderReport(integration.getReport());
      assert.match(text, /TEE_ATTESTATION_REJECTED \(upstream: HTTP 429 rate-limited\)/, fault);
      assert.ok(!text.includes("private-prompt"), fault);
    } finally { await f.remove(); }
  }
});

test("Pi's thinking level switches Chutes reasoning on and off through the sealed chat template", async () => {
  for (const [reasoning, enabled] of [["medium", true], [undefined, false]] as const) {
    const f = await fixture();
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", ...(reasoning ? { reasoning } : {}) }).result();
      assert.equal(result.stopReason, "stop");
      assert.deepEqual(f.opened().chat_template_kwargs, { thinking: enabled, enable_thinking: enabled });
      assert.equal(f.opened().reasoning_effort, undefined, "Chutes models refuse some effort values; the level only switches thinking.");
    } finally { await f.remove(); }
  }
});

test("a known Chutes template receives Pi's level as its own effort inside the sealed body", async () => {
  for (const [reasoning, kwargs] of [["high", { thinking: true, enable_thinking: true, thinking_effort: "high" }], ["xhigh", { thinking: true, enable_thinking: true, thinking_effort: "max" }]] as const) {
    const f = await fixture(undefined, { ...raw, id: "moonshotai/Kimi-K3-TEE" });
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", reasoning }).result();
      assert.equal(result.stopReason, "stop");
      assert.deepEqual(f.opened().chat_template_kwargs, kwargs);
      assert.equal(f.opened().reasoning_effort, undefined);
      const sealed = Buffer.from(await f.hops.find(h => h.method === "POST")!.arrayBuffer());
      assert.equal(sealed.includes(Buffer.from("thinking_effort")), false);
    } finally { await f.remove(); }
  }
});

test("DeepSeek-V4-Flash-0731's top-level effort travels only inside the sealed body", async () => {
  for (const [reasoning, effort] of [["high", "max"], [undefined, "none"]] as const) {
    const f = await fixture(undefined, { ...raw, id: "deepseek-ai/DeepSeek-V4-Flash-0731-TEE" });
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", ...(reasoning ? { reasoning } : {}) }).result();
      assert.equal(result.stopReason, "stop");
      assert.equal(f.opened().reasoning_effort, effort);
      assert.equal(f.opened().chat_template_kwargs, undefined);
      const sealed = Buffer.from(await f.hops.find(h => h.method === "POST")!.arrayBuffer());
      assert.equal(sealed.includes(Buffer.from("reasoning_effort")), false);
    } finally { await f.remove(); }
  }
});

test("the signed evidence body binds the appraised quote under either Chutes field name", async () => {
  for (const fault of [undefined, "legacy-signed-quote"]) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.stopReason, "stop", `${fault}: ${result.errorMessage}`);
    } finally { await f.remove(); }
  }
});

test("duplicate member names are found at any depth, including escaped spellings", () => {
  assert.equal(hasDuplicateMembers('{"a":1,"b":{"c":"x","d":[{"e":1}]},"f":"}{,\\""}'), false);
  assert.equal(hasDuplicateMembers('{"a":{"quote":"x","quote":"y"}}'), true);
  assert.equal(hasDuplicateMembers('{"nonce":"x","\\u006eonce":"y"}'), true);
  assert.equal(hasDuplicateMembers('[{"a":1},{"a":2}]'), false);
  assert.equal(hasDuplicateMembers('{"a":["a","a"],"b":"a"}'), false);
});

test("VM image 1.6.0 evidence binds the nonce and key through its workload layout at the same level", async () => {
  const f = await fixture("v16");
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.equal(result.stopReason, "stop", result.errorMessage);
    const levels = integration.getReport().routeDecisions![0]!.security!;
    assert.deepEqual([levels.code, levels.host, levels.gpu, levels.egress], [3, 1, 3, 3]);
    assert.equal(levels.evidence?.deviceCommitment, "verified");
    assert.equal(levels.evidence?.servingInventory, "unsupported");
    assert.equal(levels.evidence?.imageBinding, "verified");
    assert.ok(levels.observed.some(line => line.includes(`sha256:${"ab".repeat(32)}`) && line.includes("launch-config-1")));
  } finally { await f.remove(); }
});

test("mixed, ambiguous, duplicated or misbound 1.6.0 and earlier evidence layouts never receive a prompt", async () => {
  for (const fault of ["v16-legacy-report", "legacy-bound-report", "v16-nvtrust-body", "v16-both-gpu-fields", "legacy-gpu-evidence-body",
    "v16-signed-workload", "v16-raw-mismatch", "v16-parsed-gpus", "v16-other-chute", "v16-other-config", "v16-tdx-quote",
    "dup-quote", "v16-dup-quote", "dup-nonce"]) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.stopReason, "error", fault);
      assert.equal(f.hops.some(r => r.method === "POST"), false, fault);
    } finally { await f.remove(); }
  }
});

test("authenticated below-floor Chutes hosts can be admitted only by a policy allowing H2", async () => {
  const f = await fixture("floor");
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=outdated-firmware", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
    assert.equal(result.stopReason, "stop");
    assert.equal(integration.getReport().routeDecisions![0]!.security!.host, 2);
  } finally { await f.remove(); }
});

test("expiry during Pi's payload hook cannot send content under stale evidence", async () => {
  const f = await fixture();
  const originalNow = Date.now;
  const now = Date.now.bind(Date);
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key",
      onPayload: payload => { Date.now = () => now() + 60001; return payload; },
    }).result();
    assert.equal(result.errorMessage, "TEE_PUBLIC_SESSION_REJECTED");
    assert.equal(f.hops.some(r => r.method === "POST"), false);
  } finally { Date.now = originalNow; await f.remove(); }
});

test("a Chutes invocation rejection cannot cause a resend or plaintext fallback", async () => {
  const f = await fixture("invoke");
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", maxRetries: 5 }).result();
    assert.equal(result.stopReason, "error");
    assert.equal(f.hops.filter(r => r.method === "POST").length, 1);
  } finally { await f.remove(); }
});

test("unavailable evidence and a rate-limited invocation report a fixed cause without provider text", async () => {
  for (const [fault, error, expected] of [
    ["evidence-400", "TEE_POLICY_ROUTE_REJECTED", /TEE_ATTESTATION_REJECTED \(upstream: HTTP 400 evidence unavailable\)[\s\S]*Request result: TEE_POLICY_ROUTE_REJECTED \(upstream: HTTP 400 evidence unavailable\)/],
    ["invoke-429", "TEE_RESPONSE_REJECTED", /Request result: TEE_RESPONSE_REJECTED \(upstream: HTTP 429 rate-limited\)/],
  ] as const) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.errorMessage, error);
      const text = formatProviderReport(integration.getReport());
      assert.match(text, expected);
      assert.ok(!text.includes("chutes_version") && !text.includes("private-prompt"), text);
    } finally { await f.remove(); }
  }
});

test("a sealed record arriving in a later network read after the sealed [DONE] fails the native request", async () => {
  for (const [fault, stopReason] of [["late-after-done", "error"], ["late-close", "stop"]] as const) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.stopReason, stopReason, `${fault}: ${result.errorMessage}`);
      if (fault === "late-after-done") assert.equal(result.errorMessage, "TEE_RESPONSE_REJECTED");
      assert.ok(!JSON.stringify(result.content).includes("late"), fault);
    } finally { await f.remove(); }
  }
});

test("cancellation after an authenticated text delta aborts Chutes response reads", async () => {
  const f = await fixture("stall");
  const controller = new AbortController();
  try {
    const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    const stream = integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key", signal: controller.signal });
    for await (const event of stream) if (event.type === "text_delta") controller.abort();
    assert.equal((await stream.result()).stopReason, "aborted");
    assert.equal(f.hops.filter(r => r.method === "POST").length, 1);
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.equal(f.cancelled(), true);
  } finally { controller.abort(); await f.remove(); }
});

test("wrong nonce, swapped key, unbound or ambiguous signed quote, stale evidence, below-floor host and recipient outside the evidence closure never receive a prompt", async () => {
  for (const fault of ["nonce", "key", "signed-quote", "both-signed-quotes", "no-signed-quote", "stale", "floor", "outside"]) {
    const f = await fixture(fault);
    try {
      const integration = createChutesProvider({ policy: "trust-provider-and-host,host=current", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
      await integration.initializeCatalog();
      const result = await integration.provider.streamSimple(integration.provider.getModels()[0]!, context, { apiKey: "synthetic-key" }).result();
      assert.equal(result.stopReason, "error", fault);
      assert.equal(f.hops.some(r => r.method === "POST"), false, fault);
      if (fault === "floor") assert.equal(integration.getReport().routeDecisions![0]!.security!.host, 2);
    } finally { await f.remove(); }
  }
});

test("provider-excluding policies reject Chutes before discovery or inference", async () => {
  const f = await fixture();
  try {
    const integration = createChutesProvider({ policy: "trust-provider", catalogFetch: f.fetch, seams: { fetch: f.fetch, invoke: f.fetch, cpu: f.cpu } });
    await integration.initializeCatalog();
    assert.deepEqual(integration.provider.getModels(), []);
    const result = await integration.provider.streamSimple({ id: modelId } as any, context, { apiKey: "synthetic-key" }).result();
    assert.equal(result.stopReason, "error");
    assert.ok(f.hops.every(r => new URL(r.url).pathname === "/v1/models"));
  } finally { await f.remove(); }
});
