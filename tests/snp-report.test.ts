import assert from "node:assert/strict";
import { isBuiltin } from "node:module";
import { mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { Certificate, CertificateList, CRLNumber, Extension, Time } from "@peculiar/asn1-x509";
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

test("staggered SNP appraisals share both downloads through verification but authenticate separately", async () => {
  for (const stage of ["crl", "verification"]) {
    const fetched: string[] = [];
    let release!: () => void, entered!: () => void;
    const waiting = new Promise<void>(resolve => { entered = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    const fetch = (async (url: RequestInfo | URL) => {
      fetched.push(String(url));
      if (stage === "crl" && String(url) === TURIN_CRL_URL) { entered(); await gate; }
      return new Response(Uint8Array.of(String(url) === TURIN_CRL_URL ? 2 : 1));
    }) as typeof globalThis.fetch;
    const report = syntheticSnpReport();
    let verified = 0;
    const run = (reject: boolean) => appraiseSnpReport(report, "cd".repeat(32), {
      fetch, signal: AbortSignal.timeout(5000), verify: async ({ vcek, crl }) => {
        verified++;
        assert.deepEqual([...vcek, ...crl], [1, 2]);
        if (stage === "verification" && reject) { entered(); await gate; }
        return reject ? authenticated({ hostData: "ef".repeat(32) }) : authenticated();
      },
    });
    const first = assert.rejects(run(true), /TEE_CPU_POLICY_REJECTED/);
    await waiting;
    await new Promise<void>(resolve => setImmediate(resolve));
    const second = run(false);
    release();
    await first;
    assert.equal((await second).host, 1);
    assert.equal(verified, 2);
    assert.deepEqual(fetched.sort(), [turinVcekUrl(report), TURIN_CRL_URL].sort(), stage);
  }
});

test("later reports in one comparison reuse KDS bytes, never verification results or another comparison's inputs", async () => {
  const fetched: string[] = [];
  const fetch = (async (url: RequestInfo | URL) => {
    fetched.push(String(url));
    return new Response(Uint8Array.of(1));
  }) as typeof globalThis.fetch;
  let verified = 0;
  const run = (comparison: AbortSignal, report: Uint8Array) => appraiseSnpReport(report, "cd".repeat(32), {
    comparison, fetch, signal: AbortSignal.timeout(5000), verify: async () => { verified++; return authenticated(); },
  });
  const scope = AbortSignal.timeout(5000);
  const first = syntheticSnpReport(), other = syntheticSnpReport({ chip: [2, 2, 2, 2, 2, 2, 2, 2] });
  await run(scope, first);
  await run(scope, first);
  await run(scope, other);
  assert.deepEqual(fetched.sort(), [turinVcekUrl(first), turinVcekUrl(other), TURIN_CRL_URL].sort());
  await run(AbortSignal.timeout(5000), first);
  assert.equal(fetched.length, 5);
  assert.equal(verified, 4);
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

test("AMD collateral is fresh-only without safe storage; otherwise it persists by chip and TCB with a CRL floor", async () => {
  const { amdKds, appraiseWithKds } = await import("../packages/core/src/amd-kds.js");
  await mkdir(".scratch/work", { recursive: true });
  const directory = await mkdtemp(".scratch/work/kds-");
  const start = Math.floor(Date.now() / 1000) * 1000;
  const cache = (time = start) => amdKds({ directory, now: () => time, signal: AbortSignal.timeout(5000) });
  const url = turinVcekUrl(syntheticSnpReport());
  const cert = new Certificate(), tbs = cert.tbsCertificate;
  tbs.serialNumber = Uint8Array.of(1).buffer;
  tbs.signature.algorithm = cert.signatureAlgorithm.algorithm = tbs.subjectPublicKeyInfo.algorithm.algorithm = "1.2.3";
  tbs.validity.notBefore = new Time(new Date(start));
  tbs.validity.notAfter = new Time(new Date(start + 3600000));
  const list = new CertificateList();
  list.signatureAlgorithm.algorithm = list.tbsCertList.signature.algorithm = "1.2.3";
  list.tbsCertList.thisUpdate = new Time(new Date(start));
  const load = (key: string, edition = 10, fetched = start) => async () => {
    list.tbsCertList.nextUpdate = new Time(new Date(start + (edition === 11 ? 90000 : 3600000)));
    list.tbsCertList.crlExtensions = [new Extension({ extnID: "2.5.29.20", extnValue: new OctetString(AsnSerializer.serialize(new CRLNumber(edition))) })];
    return { url: key, fetched, headers: {}, body: Buffer.from(AsnSerializer.serialize(key === TURIN_CRL_URL ? list : cert)).toString("base64") };
  };
  const miss = async (): Promise<never> => { throw Error("cache miss"); };
  try {
    const discarded = cache();
    await discarded.get(url, load(url));
    await assert.rejects(cache().get(url, miss), /cache miss/);
    const first = cache();
    await first.get(url, load(url));
    await first.get(TURIN_CRL_URL, load(TURIN_CRL_URL));
    await first.commit();
    const warm = cache(start + 59000);
    if (process.platform === "win32" || typeof process.getuid !== "function" || !isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite")) {
      await assert.rejects(warm.get(url, miss), /cache miss/);
      await assert.rejects(warm.get(TURIN_CRL_URL, miss), /cache miss/);
      assert.deepEqual(await readdir(directory), []);
      return;
    }
    await warm.get(url, miss);
    await warm.get(TURIN_CRL_URL, miss);
    await warm.commit();
    for (const other of [url.replace("c0ffee", "c0ffef"), url.replace("118", "119")]) {
      await assert.rejects(cache().get(other, miss), /cache miss/);
    }
    const later = start + 60000;
    await assert.rejects(cache(later).get(TURIN_CRL_URL, load(TURIN_CRL_URL, 9, later)), /TEE_CPU_POLICY_REJECTED/);
    // Like the Go signed-revocation fixture: authenticate 11, then reject
    // the report. Only the CRL may persist, never this unbound VCEK.
    const other = url.replace("c0ffee", "c0ffef");
    const attempt = (valid: boolean) => appraiseWithKds({
      directory, now: () => later, signal: AbortSignal.timeout(5000), vcekUrl: other,
      load: key => load(key, valid ? 11 : 12, later)(),
      authenticateCrl: async crl => {
        if (!valid) throw Error("bad CRL signature");
        assert.equal(Buffer.from(crl).toString("base64"), (await load(TURIN_CRL_URL, 11, later)()).body);
      },
      verifyReport: async () => { throw Error("ASK was revoked"); },
    });
    await assert.rejects(attempt(false), /bad CRL signature/);
    await assert.rejects(attempt(true), /ASK was revoked/);
    assert.equal((await cache(later).get(TURIN_CRL_URL, miss)).edition, 11);
    await assert.rejects(cache(later).get(other, miss), /cache miss/);
    const expired = start + 90000;
    await assert.rejects(cache(expired).get(TURIN_CRL_URL, miss), /cache miss/);
    // Number 10 is still within its signed window after 11 expires.
    await assert.rejects(cache(expired).get(TURIN_CRL_URL, load(TURIN_CRL_URL, 10, expired)), /TEE_CPU_POLICY_REJECTED/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("the packaged SNP report verifier rejects evidence that does not chain to AMD", async () => {
  const input = { report: syntheticSnpReport(), vcek: new Uint8Array([0x30, 0]), crl: new Uint8Array([0x30, 0]), hostData: "cd".repeat(32) };
  await assert.rejects(runSnpReportVerifier(input, AbortSignal.timeout(60000)), /TEE_CPU_POLICY_REJECTED/);
  await assert.rejects(runSnpReportVerifier({ ...input, hostData: "CD".repeat(32) }, AbortSignal.timeout(60000)), /TEE_CPU_POLICY_REJECTED/);
});
