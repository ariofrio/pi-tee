import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdir, mkdtemp, rm, stat, chmod, readdir, readFile, symlink, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { Certificate, CertificateList, CRLNumber, Extension, Extensions, Time } from "@peculiar/asn1-x509";
import { IntelPcs } from "../packages/core/src/intel-pcs.js";

import { createNearCpuVerifier } from "../packages/nearai/src/cpu.js";
import type { VerifiedReport } from "@phala/dcap-qvl";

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

test("NEAR DCAP rechecks every quote and never persists the PCK chain or a rejected refresh", async () => {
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

test("verified PCS inputs persist across appraisals by FMSPC, CA and global resource, never by quote", async () => {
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
    assert.equal(files.length, 1);
    const file = resolve(f.directory, files[0]!);
    if (process.getuid) assert.equal((await stat(file)).mode & 0o777, 0o600);
    assert.doesNotMatch(await readFile(file, "utf8"), /do-not-persist/);
  } finally { await f.remove(); }
});

test("every nextUpdate is exclusive, including both CRLs; expired data never rescues a failed refresh", async () => {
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

test("unverified downloads do not advance floors; expiry and concurrent writers cannot lower them", async () => {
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

test("hourly refresh and commit recheck validity even after successful verification", async () => {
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

test("an edited signed body cannot lower its stored edition and a wrong FMSPC cannot fill the cache", async () => {
  const f = await fixture();
  try {
    await assert.rejects(f.cache().get(tcb, async () => response(tcb.replace("5080", "5081"))));
    const pcs = f.cache();
    await pcs.get(tcb, async () => response(tcb));
    await pcs.commit();
    const file = resolve(f.directory, (await readdir(f.directory))[0]!);
    const items = JSON.parse(await readFile(file, "utf8"));
    items[0].body = Buffer.from(await response(tcb, 20).arrayBuffer()).toString("base64");
    await writeFile(file, JSON.stringify(items));
    await assert.rejects(f.cache().get(tcb, async () => response(tcb)));
  } finally { await f.remove(); }
});

test("Privatemode's selected TCB edition cannot receive standard bytes or bypass the FMSPC floor", async () => {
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
    await assert.rejects(f.cache(start + 2).get(tcb, async () => response(tcb, 20)));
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

test("PCS refuses insecure storage, symlinks and an unreadable high-water mark", async () => {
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
    const file = resolve(f.directory, (await readdir(f.directory))[0]!);
    await writeFile(file, "{}");
    await assert.rejects(read());
    if (process.getuid) {
      await rm(file);
      await symlink("missing", file);
      await assert.rejects(read());
    }
  } finally { await f.remove(); }
});
