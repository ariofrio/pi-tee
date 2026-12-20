import { createHash, constants as cryptoConstants, verify as verifySignature, X509Certificate } from "node:crypto";
import { constants, intel, Quote, verify, type Collateral } from "@phala/dcap-qvl";
import { IntelPcs, rateAuthenticatedTdxHost, record, TeeError, withAbort } from "pi-tee-core";

export function base64(value: unknown, length?: number): Buffer {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new TeeError("TEE_ATTESTATION_REJECTED");
  const bytes = Buffer.from(value, "base64");
  if (!bytes.length || bytes.toString("base64") !== value || (length !== undefined && bytes.length !== length)) throw new TeeError("TEE_ATTESTATION_REJECTED");
  return bytes;
}

/** What a VM image 1.6.0 quote's workload must name: the chute asked about and the launch config discovery lists for the instance. */
export interface ChutesWorkloadExpectation { chuteId: string; configId: unknown }

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest();
const LEGACY_SIGNED = ["quote", "tdx_quote", "nvtrust_evidence"];
const WORKLOAD_SIGNED = ["quote", "gpu_evidence", "nvswitch_evidence", "workload"];

function workloadOf(value: unknown) {
  const workload = record(value);
  if (Object.keys(workload).sort().join() !== "chute_id,config_id,image_digest") throw new Error();
  const { image_digest: digest, chute_id: chuteId, config_id: configId } = workload;
  if (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error();
  for (const id of [chuteId, configId]) if (typeof id !== "string" || !/^[\x21-\x7e]{1,256}$/.test(id)) throw new Error();
  return { digest, chuteId: chuteId as string, configId: configId as string };
}

/**
 * The first half of report_data and the GPU list for the entry's layout. Before VM image 1.6.0 it is
 * n = sha256(nonce + key); from 1.6.0 an entry carrying `workload` binds
 * sha256(n ‖ image digest ‖ sha256(chute_id) ‖ sha256(config_id) ‖ sha256(gpu evidence) ‖ sha256(NVSwitch evidence)).
 * Either way n is the binding; the signed body must use exactly that layout's fields, so no entry mixes them.
 */
function layoutBinding(evidence: Record<string, unknown>, signed: Record<string, unknown>, n: Buffer, expected?: ChutesWorkloadExpectation) {
  if (evidence.workload === undefined || evidence.workload === null) {
    if (Object.keys(signed).some(key => !LEGACY_SIGNED.includes(key)) || !Object.hasOwn(signed, "nvtrust_evidence")) throw new Error();
    if (evidence.nvswitch_evidence_raw !== undefined && evidence.nvswitch_evidence_raw !== null) throw new Error();
    if (evidence.gpu_evidence_raw !== undefined && evidence.gpu_evidence_raw !== null && evidence.gpu_evidence_raw !== signed.nvtrust_evidence) throw new Error();
    const gpus = typeof signed.nvtrust_evidence === "string" ? JSON.parse(signed.nvtrust_evidence) : signed.nvtrust_evidence;
    return { workloadBound: false, first: n, gpus, observed: [] as string[] };
  }
  if (!expected || Object.keys(signed).sort().join() !== [...WORKLOAD_SIGNED].sort().join()) throw new Error();
  const workload = workloadOf(evidence.workload);
  const signedWorkload = workloadOf(signed.workload);
  if (signedWorkload.digest !== workload.digest || signedWorkload.chuteId !== workload.chuteId || signedWorkload.configId !== workload.configId) throw new Error();
  if (workload.chuteId !== expected.chuteId || workload.configId !== expected.configId) throw new Error();
  const gpuRaw = evidence.gpu_evidence_raw, switchRaw = evidence.nvswitch_evidence_raw;
  if (typeof gpuRaw !== "string" || typeof switchRaw !== "string" || gpuRaw !== signed.gpu_evidence || switchRaw !== signed.nvswitch_evidence) throw new Error();
  if (!Array.isArray(JSON.parse(switchRaw))) throw new Error();
  const first = sha256(Buffer.concat([n, Buffer.from(workload.digest.slice(7), "hex"), sha256(workload.chuteId), sha256(workload.configId), sha256(gpuRaw), sha256(switchRaw)]));
  return { workloadBound: true, first, gpus: JSON.parse(gpuRaw), observed: [`VM image 1.6.0 layout: the quote also binds image ${workload.digest}, this chute, launch config ${workload.configId} and the reported GPU and NVSwitch evidence.`] };
}

/** Whether any object in already-valid JSON text repeats a member name, compared after unescaping. */
export function hasDuplicateMembers(text: string) {
  const stack: { names?: Set<string>; expectName: boolean }[] = [];
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (char === '"') {
      let end = index + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      const top = stack.at(-1);
      if (top?.names && top.expectName) {
        const name: string = JSON.parse(text.slice(index, end + 1));
        if (top.names.has(name)) return true;
        top.names.add(name);
        top.expectName = false;
      }
      index = end;
    } else if (char === "{") stack.push({ names: new Set(), expectName: true });
    else if (char === "[") stack.push({ expectName: false });
    else if (char === "}" || char === "]") stack.pop();
    else if (char === ",") { const top = stack.at(-1); if (top?.names) top.expectName = true; }
  }
  return false;
}

export interface CpuSeams {
  collateral?: (quote: Uint8Array) => Promise<Collateral>;
  verify?: typeof verify;
}

/** Authenticates the Chutes nonce/key commitment and its host-signed evidence envelope. */
export async function verifyChutesInstance(value: unknown, publicKey: string, nonce: string, signal: AbortSignal, seams: CpuSeams = {}, expected?: ChutesWorkloadExpectation) {
  try {
    signal.throwIfAborted();
    const evidence = record(value);
    if (evidence.tee_type !== "tdx" || !/^[a-f0-9]{64}$/.test(nonce)) throw new Error();
    base64(publicKey, 1184);
    const quote = base64(evidence.quote);
    if (quote.length < 636 || quote.readUInt16LE(0) !== 4 || quote.readUInt32LE(4) !== 0x81 ||
      quote.subarray(8, 12).some(byte => byte !== 0) || quote.subarray(12, 28).toString("hex") !== "939a7233f79c4ca9940a0db3957f0607") throw new Error();
    const end = 636 + quote.readUInt32LE(632);
    if (end > quote.length || quote.subarray(end).some(byte => byte !== 0)) throw new Error();
    // DER encoding of the same Intel root pinned by pi-tee's Go verifier.
    if (createHash("sha256").update(constants.TRUSTED_ROOT_CA_DER).digest("hex") !== "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3") throw new Error();
    const pcs = new IntelPcs({ signal });
    const collateral = await withAbort(seams.collateral
      ? seams.collateral(quote) : pcs.dcap(Quote.parse(quote), intel), signal);
    const checked = (seams.verify ?? verify)(quote, collateral, Math.floor(Date.now() / 1000));
    await pcs.commit();
    signal.throwIfAborted();
    const td = checked.report.asTd10();
    if (!td || !["UpToDate", "OutOfDate"].includes(checked.status) || Buffer.from(td.tdAttributes).toString("hex") !== "0000001000000000") throw new Error();
    const certificate = new X509Certificate(base64(evidence.certificate));
    const spki = certificate.publicKey.export({ type: "spki", format: "der" });
    if (certificate.publicKey.asymmetricKeyType !== "rsa" || (certificate.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error();
    const body = base64(evidence.attested_body);
    if (!verifySignature("sha256", body, { key: certificate.publicKey, padding: cryptoConstants.RSA_PKCS1_PADDING }, base64(evidence.signature))) throw new Error();
    const signedText = new TextDecoder("utf-8", { fatal: true }).decode(body);
    const signed = JSON.parse(signedText);
    // JSON.parse keeps the last of duplicate members, so a signed body could carry an unchecked earlier one.
    if (hasDuplicateMembers(signedText)) throw new Error();
    const layout = layoutBinding(evidence, record(signed.evidence), sha256(nonce + publicKey), expected);
    if (!Buffer.concat([layout.first, sha256(spki)]).equals(Buffer.from(td.reportData))) throw new Error();
    // sek8s 1.5.0 renamed the signed TDX quote from `tdx_quote` to the platform-neutral `quote`; exactly one must bind it.
    const signedQuotes = ["quote", "tdx_quote"].filter(key => Object.hasOwn(record(signed.evidence), key)).map(key => signed.evidence[key]);
    if (signed.nonce !== nonce || signedQuotes.length !== 1 || signedQuotes[0] !== evidence.quote) throw new Error();
    if (!Array.isArray(layout.gpus) || JSON.stringify(layout.gpus) !== JSON.stringify(evidence.gpu_evidence)) throw new Error();
    const rating = rateAuthenticatedTdxHost(checked.status, td.teeTcbSvn, collateral);
    return { ...rating, workloadBound: layout.workloadBound, observed: [...rating.observed, ...layout.observed] };
  } catch {
    signal.throwIfAborted();
    throw new TeeError("TEE_ATTESTATION_REJECTED");
  }
}
