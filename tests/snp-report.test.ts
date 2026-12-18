import assert from "node:assert/strict";
import { test } from "node:test";
import { runSnpReportVerifier } from "pi-tee-core";
import { appraiseSnpReport, rateAuthenticatedSnpHost, turinVcekUrl, TURIN_CRL_URL, type AuthenticatedSnpReport } from "../packages/core/src/snp-report.js";
import { authenticated, syntheticSnpReport } from "./snp-fixture.js";

test("Turin collateral is selected from the report's chip and reported TCB, at AMD's KDS only", () => {
  assert.equal(turinVcekUrl(syntheticSnpReport()), "https://kdsintf.amd.com/vcek/v1/Turin/c0ffee0011223344?fmcSPL=1&blSPL=3&teeSPL=3&snpSPL=8&ucodeSPL=118");
  assert.equal(TURIN_CRL_URL, "https://kdsintf.amd.com/vcek/v1/Turin/crl");
  for (const report of [
    syntheticSnpReport({ cpuid: [0x19, 0x11, 0x01] }),
    syntheticSnpReport({ cpuid: [0x1a, 0x11, 0x00] }),
    syntheticSnpReport({ chip: [0, 0, 0, 0, 0, 0, 0, 0] }),
    syntheticSnpReport({ reported: [1, 3, 3, 0x80, 0, 0, 0, 0x76] }),
    syntheticSnpReport({ reported: [1, 3, 3, 8, 1, 0, 0, 0x76] }),
    syntheticSnpReport().subarray(1),
  ]) assert.throws(() => turinVcekUrl(report), /TEE_CPU_POLICY_REJECTED/);
  const tail = syntheticSnpReport();
  tail[0x1a8] = 1;
  assert.throws(() => turinVcekUrl(tail), /TEE_CPU_POLICY_REJECTED/);
});

test("SEV-SNP H1 needs the shared floors on firmware and both current and launch TCB", () => {
  assert.equal(rateAuthenticatedSnpHost(authenticated()).host, 1);
  for (const override of [
    { build: 9 }, { api: [1, 57] as [number, number] },
    { current: [3, 3, 8, 0x75, 1] }, { launch: [3, 3, 7, 0x76, 1] }, { launch: [0, 3, 8, 0x76, 1] },
    { cpu: "19/11/01" },
  ]) {
    const rating = rateAuthenticatedSnpHost(authenticated(override));
    assert.equal(rating.host, 2, JSON.stringify(override));
    assert.ok(rating.observed.some(line => /below pi-tee's floors/.test(line)), JSON.stringify(rating.observed));
  }
  assert.ok(rateAuthenticatedSnpHost(authenticated()).observed.some(line => line === "Authenticated SEV-SNP 1a/02/01 firmware 1.58 build 10; current TCB bootloader 03, TEE 03, SNP 08, microcode 76, FMC 01; launch TCB bootloader 03, TEE 03, SNP 08, microcode 76, FMC 01."));
});

test("SNP appraisal fetches only AMD's collateral and accepts only a well-formed authenticated result", async () => {
  const report = syntheticSnpReport();
  const fetched: string[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    fetched.push(`${request.url} ${init?.redirect}`);
    return new Response(new Uint8Array([request.url.endsWith("/crl") ? 2 : 1]));
  }) as typeof globalThis.fetch;
  const hostData = "cd".repeat(32);
  let seen: { report: Uint8Array; vcek: Uint8Array; crl: Uint8Array; hostData: string } | undefined;
  const result = await appraiseSnpReport(report, hostData, { signal: AbortSignal.timeout(10000), fetch, verify: async input => { seen = input; return authenticated(); } });
  assert.equal(result.host, 1);
  assert.deepEqual([...seen!.vcek], [1]);
  assert.deepEqual([...seen!.crl], [2]);
  assert.equal(seen!.hostData, hostData);
  assert.deepEqual(seen!.report, report);
  assert.deepEqual(fetched.sort(), [`${TURIN_CRL_URL} error`, `${turinVcekUrl(report)} error`].sort());

  for (const bad of [
    authenticated({ hostData: "ce".repeat(32) }),
    authenticated({ cpu: "19/11/01" }),
    { ...authenticated(), extra: true } as AuthenticatedSnpReport,
    authenticated({ reportData: "ab".repeat(63) }),
    authenticated({ current: [3, 3, 8, 0x76] }),
  ]) await assert.rejects(appraiseSnpReport(report, hostData, { signal: AbortSignal.timeout(10000), fetch, verify: async () => bad }), /TEE_CPU_POLICY_REJECTED/, JSON.stringify(bad));
  await assert.rejects(appraiseSnpReport(report, hostData, { signal: AbortSignal.timeout(10000), verify: async () => authenticated(),
    fetch: (async () => new Response("unavailable", { status: 503 })) as typeof globalThis.fetch }));
});

test("KDS rate limits are waited out once within Retry-After, and concurrent appraisals share one VCEK download", async () => {
  const report = syntheticSnpReport();
  const hostData = "cd".repeat(32);
  const verify = async () => authenticated();
  let vcekRequests = 0, crlRequests = 0;
  const limited = (async (input: RequestInfo | URL) => {
    if (String(input).endsWith("/crl")) return ++crlRequests === 1 ? new Response("", { status: 429, headers: { "retry-after": "0" } }) : new Response(new Uint8Array([2]));
    vcekRequests++;
    await new Promise(resolve => setTimeout(resolve, 20));
    return new Response(new Uint8Array([1]));
  }) as typeof globalThis.fetch;
  const results = await Promise.all([1, 2].map(() => appraiseSnpReport(report, hostData, { signal: AbortSignal.timeout(10000), fetch: limited, verify })));
  assert.deepEqual(results.map(result => result.host), [1, 1]);
  assert.equal(vcekRequests, 1);
  for (const header of [{}, { "retry-after": "3600" }, { "retry-after": "soon" }, { "retry-after": "0e6" }, { "retry-after": "-0" }, { "retry-after": "1.5" }] as Record<string, string>[]) {
    let requests = 0;
    const started = Date.now();
    const refusing = (async () => { requests++; return new Response("", { status: 429, headers: header }); }) as typeof globalThis.fetch;
    await assert.rejects(appraiseSnpReport(report, hostData, { signal: AbortSignal.timeout(10000), fetch: refusing, verify }), /TEE_ATTESTATION_REJECTED/);
    assert.ok(Date.now() - started < 2000 && requests === 2, JSON.stringify(header));
  }
});

test("a shared VCEK download outlives a cancelled caller, and each caller is cancelled on its own", async () => {
  let vcekRequests = 0;
  const slow = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input).endsWith("/crl")) return new Response(new Uint8Array([2]));
    vcekRequests++;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, 75);
      init?.signal?.addEventListener("abort", () => { clearTimeout(timer); reject(init.signal!.reason); }, { once: true });
    });
    return new Response(new Uint8Array([1]));
  }) as typeof globalThis.fetch;
  const first = new AbortController(), second = new AbortController();
  const run = (signal: AbortSignal) => appraiseSnpReport(syntheticSnpReport({ chip: [9, 9, 9, 9, 9, 9, 9, 9] }), "cd".repeat(32), { signal, fetch: slow, verify: async () => authenticated() });
  const appraisals = [run(first.signal), run(second.signal)];
  first.abort(new Error("first caller cancelled"));
  const [cancelled, active] = await Promise.allSettled(appraisals) as [PromiseSettledResult<unknown>, PromiseSettledResult<unknown>];
  assert.equal(cancelled.status, "rejected");
  assert.match(String((cancelled as PromiseRejectedResult).reason), /first caller cancelled/);
  assert.equal(active.status, "fulfilled");
  assert.equal(vcekRequests, 1);
});

test("the packaged SNP report verifier rejects evidence that does not chain to AMD", async () => {
  const input = { report: syntheticSnpReport(), vcek: new Uint8Array([0x30, 0]), crl: new Uint8Array([0x30, 0]), hostData: "cd".repeat(32) };
  await assert.rejects(runSnpReportVerifier(input, AbortSignal.timeout(60000)), /TEE_CPU_POLICY_REJECTED/);
  await assert.rejects(runSnpReportVerifier({ ...input, hostData: "CD".repeat(32) }, AbortSignal.timeout(60000)), /TEE_CPU_POLICY_REJECTED/);
});
