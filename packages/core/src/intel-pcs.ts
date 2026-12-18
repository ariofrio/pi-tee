import { CollateralStore, crlWindow, requireCollateral as requirePcs, type Download, type StoreOptions } from "./collateral-store.js";
import { TeeError } from "./policy.js";
import { readBoundedBody, withAbort } from "./transport.js";

const API = "https://api.trustedservices.intel.com";
const TDX = API + "/tdx/certification/v4";
const PCK = API + "/sgx/certification/v4/pckcrl";
const ROOT = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const MAX_BODY = 1024 * 1024;
const MAX_ENTRIES = 128;

function resource(url: string): { key: string; headers: string[]; minimum?: number } {
  if (url === ROOT) return { key: "root", headers: [] };
  if (url === TDX + "/qe/identity" || url === TDX + "/qe/identity?update=standard")
    return { key: "qe", headers: ["sgx-enclave-identity-issuer-chain"] };
  for (const ca of ["processor", "platform"]) {
    if (url === PCK + "?ca=" + ca + "&encoding=der") return { key: ca, headers: ["sgx-pck-crl-issuer-chain"] };
  }
  const prefix = TDX + "/tcb?fmspc=";
  const match = /^([0-9a-fA-F]{12})(?:&tcbEvaluationDataNumber=([1-9]\d{0,9}))?$/.exec(url.slice(prefix.length));
  requirePcs(url.startsWith(prefix) && match);
  return { key: match[1]!.toUpperCase(), minimum: match[2] ? Number(match[2]) : undefined,
    headers: ["tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"] };
}

function selector(url: string) {
  const { key, minimum } = resource(url);
  return minimum === undefined ? key : key + ":" + minimum;
}

function timestamp(value: unknown) {
  requirePcs(typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value));
  const time = Date.parse(value);
  requirePcs(Number.isFinite(time) && new Date(time).toISOString() === (value.includes(".") ? value : value.replace("Z", ".000Z")));
  return time;
}

// These are scheduling and rollback checks only. DCAP or the SDK must still
// verify these exact bytes against Intel's root for every new appraisal.
function inspect(entry: Download) {
  const { key, headers, minimum } = resource(entry.url);
  const bytes = Buffer.from(entry.body, "base64");
  requirePcs(bytes.length <= MAX_BODY && bytes.toString("base64") === entry.body && Number.isSafeInteger(entry.fetched));
  requirePcs(Object.keys(entry.headers).length === (headers.length ? 1 : 0) &&
    (!headers.length || headers.some(h => typeof entry.headers[h] === "string" && entry.headers[h]!.length > 0)));
  let issued: number, expires: number, edition: number;
  if (key === "root" || key === "platform" || key === "processor") {
    ({ issued, expires, edition } = crlWindow(bytes));
  } else {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const envelope = JSON.parse(text);
    const body = key === "qe" ? envelope.enclaveIdentity : envelope.tcbInfo;
    // Avoid JSON ambiguities between DCAP's reserialization and Go's raw signed object.
    requirePcs(JSON.stringify(envelope) === text && Object.keys(envelope).length === 2 && typeof envelope.signature === "string");
    requirePcs(key === "qe" ? body.id === "TD_QE" : body.id === "TDX" && body.fmspc.toUpperCase() === key);
    issued = timestamp(body.issueDate);
    expires = timestamp(body.nextUpdate);
    edition = body.tcbEvaluationDataNumber;
  }
  requirePcs(Number.isSafeInteger(edition) && edition >= (minimum ?? 0) && issued <= entry.fetched && entry.fetched < expires);
  return { issued, expires, edition };
}

async function download(url: string, load: () => Promise<Response>, signal: AbortSignal) {
  const response = await withAbort(load(), signal);
  if (response.status !== 200 || response.redirected || (response.url && response.url !== url)) {
    void response.body?.cancel().catch(() => undefined);
    throw new TeeError("TEE_CPU_POLICY_REJECTED");
  }
  const headers: Record<string, string> = {};
  for (const name of resource(url).headers) {
    const value = response.headers.get(name);
    if (value) headers[name] = value;
  }
  const body = Buffer.from(await readBoundedBody(response.body, MAX_BODY, signal)).toString("base64");
  return { url, headers, body };
}

const pending = new Map<string, ReturnType<typeof download>>();
function shared(url: string) {
  let result = pending.get(url);
  if (!result) {
    requirePcs(pending.size < MAX_ENTRIES);
    const signal = AbortSignal.timeout(30000);
    result = download(url, () => fetch(url, { redirect: "error", signal }), signal);
    pending.set(url, result);
    void result.catch(() => undefined).finally(() => pending.delete(url));
  }
  return result;
}

/** One appraisal. A failed verifier discards its downloads without advancing any floor. */
export class IntelPcs {
  private readonly store: CollateralStore;
  private readonly now: () => number;
  private readonly signal: AbortSignal;

  constructor(options: StoreOptions) {
    this.signal = options.signal;
    this.now = options.now ?? Date.now;
    // Standard and explicit evaluation-number queries can legitimately differ.
    this.store = new CollateralStore({ name: "intel-pcs", selector, inspect }, options);
  }

  async get(url: string, load?: () => Promise<Response>) {
    const entry = await this.store.get(url, async () => {
      const data = await (load ? download(url, load, this.signal) : withAbort(shared(url), this.signal));
      return { ...data, fetched: this.now() };
    });
    return new Response(Buffer.from(entry.body, "base64"), { headers: entry.headers });
  }

  /** Same standard TDX v4 resources and serialization as dcap-qvl 0.6.3.
   * Omit pck_certificate_chain: verify must use this quote's own type-5 chain,
   * never a cached leaf or an encrypted-PPID lookup. */
  async dcap<Q extends { header: { teeType: number } }>(quote: Q, intel: { getFmspc(q: Q): Buffer; getCa(q: Q): string }) {
    requirePcs(quote.header.teeType === 0x81);
    const fmspc = intel.getFmspc(quote).toString("hex").toUpperCase();
    const ca = intel.getCa(quote);
    const [pck, tcb, qe, root] = await Promise.all([
      this.get(PCK + "?ca=" + ca + "&encoding=der"), this.get(TDX + "/tcb?fmspc=" + fmspc),
      this.get(TDX + "/qe/identity?update=standard"), this.get(ROOT),
    ]);
    const info = JSON.parse(await tcb.text()), identity = JSON.parse(await qe.text());
    return {
      pck_crl_issuer_chain: decodeURIComponent(pck.headers.get("sgx-pck-crl-issuer-chain")!),
      root_ca_crl: Array.from(new Uint8Array(await root.arrayBuffer())),
      pck_crl: Array.from(new Uint8Array(await pck.arrayBuffer())),
      tcb_info_issuer_chain: decodeURIComponent(tcb.headers.get("sgx-tcb-info-issuer-chain") ?? tcb.headers.get("tcb-info-issuer-chain")!),
      tcb_info: JSON.stringify(info.tcbInfo),
      tcb_info_signature: Array.from(Buffer.from(info.signature, "hex")),
      qe_identity_issuer_chain: decodeURIComponent(qe.headers.get("sgx-enclave-identity-issuer-chain")!),
      qe_identity: JSON.stringify(identity.enclaveIdentity),
      qe_identity_signature: Array.from(Buffer.from(identity.signature, "hex")),
    };
  }

  commit() { return this.store.commit(); }
}
