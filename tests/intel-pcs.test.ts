import assert from "node:assert/strict";
import { test } from "node:test";
import { isBuiltin } from "node:module";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, stat, chmod, readdir, readFile, symlink, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { Certificate, CertificateList, CRLNumber, Extension, Extensions, Time } from "@peculiar/asn1-x509";
import { IntelPcs } from "../packages/core/src/intel-pcs.js";

import { createNearCpuVerifier } from "../packages/nearai/src/cpu.js";
import type { VerifiedReport } from "@phala/dcap-qvl";

const diskTest = process.platform !== "win32" && typeof process.getuid === "function" &&
  isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite") ? test : test.skip;
const start = Math.floor(Date.now() / 1000) * 1000;
const hour = 3600000;
const api = "https://api.trustedservices.intel.com";
const tcb = api + "/tdx/certification/v4/tcb?fmspc=50806F000000";
const qe = api + "/tdx/certification/v4/qe/identity";
const pck = api + "/sgx/certification/v4/pckcrl?ca=platform&encoding=der";
const root = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const urls = [tcb, qe, pck, root];

function response(url: string, edition = 21, until = start + 30 * 24 * hour, from = start) {
  const headers = new Headers({ "request-id": "do-not-persist" });
  const fields = { issueDate: new Date(from).toISOString(), nextUpdate: new Date(until).toISOString(), tcbEvaluationDataNumber: edition };
  if (url.includes("/tcb?")) {
    headers.set("TCB-Info-Issuer-Chain", "tcb%20issuer");
    return Response.json({ tcbInfo: { id: "TDX", fmspc: new URL(url).searchParams.get("fmspc"), ...fields }, signature: "ab" }, { headers });
  }
  if (url.includes("/qe/")) {
    headers.set("SGX-Enclave-Identity-Issuer-Chain", "qe%20issuer");
    return Response.json({ enclaveIdentity: { id: "TD_QE", ...fields }, signature: "cd" }, { headers });
  }
  if (url !== root) headers.set("SGX-PCK-CRL-Issuer-Chain", "pck%20issuer");
  const list = new CertificateList();
  list.signatureAlgorithm.algorithm = list.tbsCertList.signature.algorithm = "1.2.3";
  list.tbsCertList.thisUpdate = new Time(new Date(from));
  list.tbsCertList.nextUpdate = new Time(new Date(until));
  list.tbsCertList.crlExtensions = [new Extension({ extnID: "2.5.29.20", extnValue: new OctetString(AsnSerializer.serialize(new CRLNumber(edition))) })];
  return new Response(AsnSerializer.serialize(list), { headers });
}

async function fixture() {
  await mkdir(".scratch/work", { recursive: true });
  const directory = await mkdtemp(resolve(".scratch/work/pcs-"));
  const cache = (time = start) => new IntelPcs({ directory, now: () => time, signal: AbortSignal.timeout(30000) });
  return { directory, cache, remove: () => rm(directory, { recursive: true, force: true }) };
}

// Structurally parseable quote and PCK extension; no real key, signature or provider bytes.
function quote(serial: number) {
  const cert = new Certificate(), tbs = cert.tbsCertificate;
  tbs.serialNumber = Uint8Array.of(serial).buffer;
  cert.signatureAlgorithm.algorithm = tbs.signature.algorithm = tbs.subjectPublicKeyInfo.algorithm.algorithm = "1.2.3";
  tbs.extensions = new Extensions([new Extension({ extnID: "1.2.840.113741.1.13.1",
    extnValue: new OctetString(Buffer.from("30163014060a2a864886f84d010d0104040650806f000000", "hex")) })]);
  const chain = Buffer.from("-----BEGIN CERTIFICATE-----\n" + Buffer.from(AsnSerializer.serialize(cert)).toString("base64") + "\n-----END CERTIFICATE-----");
  const bytes = Buffer.alloc(636 + 128 + 6 + 450 + 6);
  bytes.writeUInt16LE(4);
  bytes.writeUInt32LE(0x81, 4);
  bytes.writeUInt32LE(bytes.length - 636 + chain.length, 632);
  bytes.writeUInt16LE(6, 764);
  bytes.writeUInt32LE(456 + chain.length, 766);
  bytes.writeUInt16LE(5, bytes.length - 6);
  bytes.writeUInt32LE(chain.length, bytes.length - 4);
  return Buffer.concat([bytes, chain]);
}

diskTest("NEAR DCAP rechecks every quote and never persists the PCK chain or a rejected refresh", async () => {
  const f = await fixture(), original = globalThis.fetch, previous = process.env.XDG_CACHE_HOME;
  process.env.XDG_CACHE_HOME = f.directory;
  try {
    const calls: string[] = [], seen: number[] = [];
    globalThis.fetch = (async input => {
      const url = String(input);
      calls.push(url);
      return response(url);
    }) as typeof fetch;
    const check = createNearCpuVerifier({
      onRating: () => {},
      verify(bytes, collateral) {
        seen.push(bytes.length);
        assert.equal("pck_certificate_chain" in collateral, false);
        assert.equal(collateral.tcb_info_issuer_chain, "tcb issuer");
        assert.equal(collateral.pck_crl_issuer_chain, "pck issuer");
        assert.equal(collateral.qe_identity_issuer_chain, "qe issuer");
        assert.deepEqual(collateral.qe_identity_signature, [205]);
        if (seen.length !== 2) throw Error("signature rejected");
        return { status: "UpToDate", advisory_ids: [], report: { asTd10: () => ({
          teeTcbSvn: new Uint8Array(16), tdAttributes: new Uint8Array(8), reportData: new Uint8Array(64),
        }) } } as unknown as VerifiedReport;
      },
    });
    await assert.rejects(Promise.resolve(check(quote(1).toString("hex"))), /signature rejected/);
    await check(quote(2).toString("hex"));
    await assert.rejects(Promise.resolve(check(quote(3).toString("hex"))), /signature rejected/);
    assert.equal(seen.length, 3);
    const expected = [tcb, qe + "?update=standard", pck.replace("platform", "processor"), root];
    assert.deepEqual(calls.sort(), [...expected, ...expected].sort());
  } finally {
    globalThis.fetch = original;
    if (previous === undefined) delete process.env.XDG_CACHE_HOME; else process.env.XDG_CACHE_HOME = previous;
    await f.remove();
  }
});

test("without POSIX ownership NEAR fetches and verifies every time without touching storage", async () => {
  const f = await fixture(), original = globalThis.fetch, previous = process.env.XDG_CACHE_HOME;
  const uid = Object.getOwnPropertyDescriptor(process, "getuid");
  process.env.XDG_CACHE_HOME = f.directory;
  let requests = 0, verified = 0;
  try {
    Object.defineProperty(process, "getuid", { configurable: true, value: undefined });
    globalThis.fetch = (async input => { requests++; return response(String(input)); }) as typeof fetch;
    const check = createNearCpuVerifier({
      onRating: () => {},
      verify() {
        if (++verified === 2) throw Error("bad signature");
        return { status: "UpToDate", advisory_ids: [], report: { asTd10: () => ({
          teeTcbSvn: new Uint8Array(16), tdAttributes: new Uint8Array(8), reportData: new Uint8Array(64),
        }) } } as unknown as VerifiedReport;
      },
    });
    await check(quote(1).toString("hex"));
    await assert.rejects(Promise.resolve(check(quote(2).toString("hex"))), /bad signature/);
    assert.equal(requests, 8);
    assert.equal(verified, 2);
    await assert.rejects(f.cache().get(qe, async () => response(qe, 20, start)));
    await assert.rejects(f.cache().get(root, async () => new Response(new Uint8Array(1024 * 1024 + 1))));
    assert.deepEqual(await readdir(f.directory), []);
  } finally {
    if (uid) Object.defineProperty(process, "getuid", uid); else Reflect.deleteProperty(process, "getuid");
    globalThis.fetch = original;
    if (previous === undefined) delete process.env.XDG_CACHE_HOME; else process.env.XDG_CACHE_HOME = previous;
    await f.remove();
  }
});

const noSqliteTest = !process.versions.bun && process.allowedNodeEnvironmentFlags.has("--no-experimental-sqlite") ? test : test.skip;
noSqliteTest("Node without SQLite fetches fresh inputs without accessing the cache", async () => {
  const f = await fixture();
  try {
    const check = spawnSync(process.execPath, ["--no-experimental-sqlite", "--input-type=module", "-e", `
      import { IntelPcs } from "pi-tee-core";
      import assert from "node:assert/strict";
      let calls = 0;
      for (let i = 0; i < 2; i++) {
        const pcs = new IntelPcs({ directory: process.argv[1], signal: AbortSignal.timeout(5000) });
        await pcs.get(process.argv[2], async () => {
          calls++;
          return new Response(process.argv[3], { headers: { "SGX-Enclave-Identity-Issuer-Chain": "fixture" } });
        });
        await pcs.commit();
      }
      assert.equal(calls, 2);
    `, resolve(f.directory, "absent"), qe, await response(qe).text()], { timeout: 15000 });
    assert.equal(check.status, 0, String(check.stderr));
    assert.deepEqual(await readdir(f.directory), []);
  } finally { await f.remove(); }
});

diskTest("verified PCS inputs persist across appraisals by FMSPC, CA and global resource, never by quote", async () => {
  const f = await fixture();
  try {
    const calls: string[] = [];
    for (const batch of [urls, urls, [tcb.toLowerCase(), qe + "?update=standard", pck, root],
      [tcb.replace("5080", "5081"), qe, pck.replace("platform", "processor"), root]]) {
      const pcs = f.cache();
      for (const url of batch) {
        const result = await pcs.get(url, async () => { calls.push(url); return response(url); });
        assert.deepEqual(await result.arrayBuffer(), await response(url === tcb.toLowerCase() ? tcb : url).arrayBuffer());
        assert.equal(result.headers.has("request-id"), false);
      }
      await pcs.commit();
    }
    assert.deepEqual(calls, [...urls, tcb.replace("5080", "5081"), pck.replace("platform", "processor")]);
    const files = await readdir(f.directory);
    assert.ok(files.includes("v1.json"));
    for (const name of files) {
      const file = resolve(f.directory, name);
      assert.equal((await stat(file)).mode & 0o777, 0o600);
      assert.doesNotMatch(await readFile(file, "utf8"), /do-not-persist/);
    }
  } finally { await f.remove(); }
});

diskTest("every nextUpdate is exclusive, including both CRLs; expired data never rescues a failed refresh", async () => {
  for (const url of urls) {
    const f = await fixture();
    try {
      const first = f.cache();
      await first.get(url, async () => response(url, 21, start + 1000));
      await first.commit();
      await f.cache(start + 999).get(url, async () => assert.fail("early fetch"));
      for (const load of [async () => { throw Error("down"); }, async () => response(url, 21, start + 1000),
        async () => response(url, 21, start + hour, start + 2000), async () => new Response("malformed")]) {
        await assert.rejects(f.cache(start + 1000).get(url, load));
      }
      const fresh = f.cache(start + 1000);
      await fresh.get(url, async () => response(url, 22));
      await fresh.commit();
    } finally { await f.remove(); }
  }
});

diskTest("unverified downloads do not advance floors; expiry and concurrent writers cannot lower them", async () => {
  for (const url of urls) {
    const f = await fixture();
    try {
      await f.cache().get(url, async () => response(url, 99));
      const slow = f.cache(), fast = f.cache();
      await slow.get(url, async () => response(url, 20));
      await fast.get(url, async () => response(url, 22, start + hour));
      await fast.commit();
      await assert.rejects(slow.commit());
      await assert.rejects(f.cache(start + hour).get(url, async () => response(url, 21)));
      await f.cache(start + hour).get(url, async () => response(url, 22));
    } finally { await f.remove(); }
  }
});

diskTest("hourly refresh and commit recheck validity even after successful verification", async () => {
  const f = await fixture();
  try {
    const pcs = f.cache();
    await pcs.get(qe, async () => response(qe));
    await pcs.commit();
    await assert.rejects(f.cache(start + hour).get(qe, async () => response(qe, 20)));
    let now = start;
    const late = new IntelPcs({ directory: f.directory, signal: AbortSignal.timeout(5000), now: () => now });
    await late.get(root, async () => response(root, 21, start + 1000));
    now += 1000;
    await assert.rejects(late.commit());
  } finally { await f.remove(); }
});

diskTest("an edited signed body cannot lower its stored edition and a wrong FMSPC cannot fill the cache", async () => {
  const f = await fixture();
  try {
    await assert.rejects(f.cache().get(tcb, async () => response(tcb.replace("5080", "5081"))));
    const pcs = f.cache();
    await pcs.get(tcb, async () => response(tcb));
    await pcs.commit();
    const file = resolve(f.directory, "v1.json");
    const items = JSON.parse(await readFile(file, "utf8"));
    items[0].body = Buffer.from(await response(tcb, 20).arrayBuffer()).toString("base64");
    await writeFile(file, JSON.stringify(items));
    await assert.rejects(f.cache().get(tcb, async () => response(tcb, 20)));
    const repaired = f.cache();
    await repaired.get(tcb, async () => response(tcb, 21));
    await repaired.commit();
  } finally { await f.remove(); }
});

diskTest("standard and selected TCB editions have independent bytes and monotonic floors", async () => {
  const selected = tcb.toLowerCase() + "&tcbEvaluationDataNumber=21";
  const f = await fixture();
  try {
    const initial = f.cache();
    await initial.get(tcb, async () => response(tcb, 20));
    await initial.commit();
    await assert.rejects(f.cache(start + 1).get(selected, async () => response(selected, 20)));
    const next = f.cache(start + 1);
    await next.get(selected, async () => response(selected, 21));
    await next.commit();
    await f.cache(start + 2).get(selected, async () => assert.fail("miss"));
    await f.cache(start + 2).get(tcb, async () => assert.fail("standard 20 should still hit"));
    const updated = f.cache(start + 2 * hour);
    await updated.get(tcb, async () => response(tcb, 22));
    await updated.get(selected, async () => response(selected, 21));
    await updated.commit();
    const refresh = f.cache(start + 3 * hour);
    await assert.rejects(refresh.get(tcb, async () => response(tcb, 21)));
    await refresh.get(selected, async () => response(selected, 23));
    await refresh.commit();
    await assert.rejects(f.cache(start + 4 * hour).get(selected, async () => response(selected, 22)));
    await f.cache(start + 4 * hour).get(tcb, async () => response(tcb, 22));
  } finally { await f.remove(); }
});

test("PCS limits request scope and downloaded size; an SDK retry uses the same staged bytes", async () => {
  const f = await fixture();
  try {
    const pcs = f.cache();
    let calls = 0;
    const load = async () => { calls++; return response(qe); };
    await assert.rejects(pcs.get(qe + "?update=early", load));
    await assert.rejects(pcs.get(root, async () => new Response(new Uint8Array(1024 * 1024 + 1))));
    await pcs.get(qe, load);
    await pcs.get(qe, load);
    assert.equal(calls, 1);
    assert.deepEqual(await readdir(f.directory), []);
  } finally { await f.remove(); }
});

const platform = (i: number) => tcb.slice(0, -12) + i.toString(16).padStart(12, "0");

diskTest("a full body store evicts older bytes but never their floors", async () => {
  const f = await fixture();
  try {
    const padded = async (i: number) => {
      const data = response(platform(i));
      const envelope = await data.json();
      envelope.tcbInfo.padding = "x".repeat(700000);
      return Response.json(envelope, { headers: data.headers });
    };
    let now = start;
    const batch = new IntelPcs({ directory: f.directory, signal: AbortSignal.timeout(30000), now: () => now });
    for (let i = 0; i < 8; i++, now++) await batch.get(platform(i), () => padded(i));
    await batch.commit();
    const fresh = f.cache(now);
    await fresh.get(platform(8), () => padded(8));
    await fresh.commit();
    assert.ok((await stat(resolve(f.directory, "v1.json"))).size <= 8 * 1024 * 1024);
    const warm = f.cache(now + 1);
    for (let i = 1; i <= 8; i++) await warm.get(platform(i), async () => assert.fail("newer body evicted"));
    await assert.rejects(warm.get(platform(0), async () => response(platform(0), 20)), { code: "TEE_CPU_POLICY_REJECTED" });
    await warm.get(platform(0), async () => response(platform(0), 22));
    await warm.commit();
  } finally { await f.remove(); }
});

diskTest("receipt capacity leaves unknown selectors fresh-only and preserves all known floors", async () => {
  const f = await fixture();
  try {
    const full = f.cache();
    for (let i = 0; i < 128; i++) await full.get(platform(i), async () => response(platform(i)));
    await full.commit();
    let misses = 0;
    for (let i = 1; i <= 2; i++) {
      const mixed = f.cache(start + i * hour);
      await mixed.get(platform(128), async () => { misses++; return response(platform(128)); });
      await mixed.get(platform(0), async () => response(platform(0), 21 + i));
      await mixed.commit();
    }
    await f.cache(start + 2 * hour + 1).get(platform(128), async () => { misses++; return response(platform(128)); });
    assert.equal(misses, 3);
    const later = f.cache(start + 3 * hour);
    await assert.rejects(later.get(platform(0), async () => response(platform(0), 22)));
    await assert.rejects(later.get(platform(127), async () => response(platform(127), 20)));
    const receipts = JSON.parse(await readFile(resolve(f.directory, "floors.json"), "utf8"));
    assert.equal(receipts.items.length, 128);
  } finally { await f.remove(); }
});

diskTest("editing the cached fetch time cannot extend the hourly refresh", async () => {
  const f = await fixture();
  try {
    const pcs = f.cache();
    await pcs.get(qe, async () => response(qe));
    await pcs.commit();
    const file = resolve(f.directory, "v1.json"), entries = JSON.parse(await readFile(file, "utf8"));
    entries[0].fetched = start + 2 * hour;
    await writeFile(file, JSON.stringify(entries));
    await assert.rejects(f.cache(start + 2 * hour).get(qe, async () => { throw Error("offline"); }), /offline/);
  } finally { await f.remove(); }
});

diskTest("restoring one file never rolls an authenticated floor back, even after expiry", async () => {
  for (const name of ["v1.json", "floors.json", "mirror.json"]) {
    const f = await fixture();
    try {
      const first = f.cache(), newer = f.cache(start + hour);
      await first.get(tcb, async () => response(tcb, 20));
      await first.commit();
      const file = resolve(f.directory, name), old = await readFile(file);
      await newer.get(tcb, async () => response(tcb, 22, start + 2 * hour));
      await newer.commit();
      await writeFile(file, old);
      await assert.rejects(f.cache(start + 3 * hour).get(tcb, async () => response(tcb, 20)));
      await f.cache(start + 3 * hour).get(tcb, async () => response(tcb, 22));
    } finally { await f.remove(); }
  }
});

diskTest("corrupt high editions trigger fresh verification, never a persistent veto or a cached verdict", async () => {
  for (const name of ["v1.json", "floors.json", "mirror.json"]) {
    const f = await fixture();
    try {
      const first = f.cache();
      await first.get(tcb, async () => response(tcb, 21));
      await first.commit();
      const file = resolve(f.directory, name);
      const text = await readFile(file, "utf8");
      assert.match(text, /"edition":21/);
      let poisoned = text.replace('"edition":21', '"edition":999999');
      if (name === "v1.json") {
        const entries = JSON.parse(poisoned);
        entries[0].body = Buffer.from(await response(tcb, 999999).arrayBuffer()).toString("base64");
        poisoned = JSON.stringify(entries);
      }
      await writeFile(file, poisoned);
      await assert.rejects(f.cache().get(tcb, async () => response(tcb, 20)));
      let calls = 0;
      const load = async () => { calls++; return response(tcb, 22); };
      await f.cache().get(tcb, load); // discarded after verifier failure
      const verified = f.cache();
      await verified.get(tcb, load);
      await verified.commit();
      await f.cache().get(tcb, async () => assert.fail("not repaired"));
      assert.equal(calls, 2);
    } finally { await f.remove(); }
  }
});

diskTest("an abandoned writing directory cannot block recovery and writers never lose a higher floor", async () => {
  const f = await fixture();
  try {
    await mkdir(resolve(f.directory, "writing"), { mode: 0o700 });
    const path = resolve(f.directory, "writer.lock");
    await writeFile(path, "", { mode: 0o600 });
    const crash = spawnSync("node", ["--input-type=module", "-e", `
      import { DatabaseSync } from "node:sqlite";
      const lock = new DatabaseSync(process.argv[1]);
      lock.exec("BEGIN EXCLUSIVE");
      process.kill(process.pid, "SIGKILL");
    `, path], { timeout: 10000 });
    assert.equal(crash.signal, "SIGKILL", String(crash.stderr));
    const writers = await Promise.all(Array.from({ length: 8 }, async (_, i) => {
      const writer = f.cache();
      await writer.get(tcb, async () => response(tcb, 21 + i));
      return writer;
    }));
    const results = await Promise.allSettled(writers.map(w => w.commit()));
    assert.equal(results.at(-1)!.status, "fulfilled");
    await assert.rejects(f.cache(start + hour).get(tcb, async () => response(tcb, 27)));
  } finally { await f.remove(); }
});

diskTest("PCS refuses insecure storage and symlinks, but refetches after malformed data", async () => {
  const f = await fixture();
  try {
    const read = () => f.cache().get(qe, async () => response(qe));
    if (process.getuid) {
      await chmod(f.directory, 0o755);
      await assert.rejects(read());
      await chmod(f.directory, 0o700);
    }
    const pcs = f.cache();
    await pcs.get(qe, async () => response(qe));
    await pcs.commit();
    const file = resolve(f.directory, "v1.json");
    await writeFile(file, "{}");
    await read();
    if (process.getuid) {
      await rm(file);
      await symlink("missing", file);
      await assert.rejects(read());
    }
  } finally { await f.remove(); }
});
