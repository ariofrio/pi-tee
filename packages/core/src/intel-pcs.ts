import { AsnParser } from "@peculiar/asn1-schema";
import { CertificateList, CRLNumber } from "@peculiar/asn1-x509";
import { randomBytes } from "node:crypto";
import { lstat, mkdir, readFile, rename, rm, rmdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { TeeError } from "./policy.js";
import { readBoundedBody, withAbort } from "./transport.js";

const API = "https://api.trustedservices.intel.com";
const TDX = API + "/tdx/certification/v4";
const PCK = API + "/sgx/certification/v4/pckcrl";
const ROOT = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const REFRESH = 3600000;
const MAX_BODY = 1024 * 1024;
const MAX_FILE = 8 * MAX_BODY;
const MAX_ENTRIES = 128;

function requirePcs(ok: unknown): asserts ok {
  if (!ok) throw new TeeError("TEE_CPU_POLICY_REJECTED");
}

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

type Download = { url: string; body: string; headers: Record<string, string>; fetched: number };
type Window = { issued: number; expires: number; edition: number };
type Entry = Download & Window;

function timestamp(value: unknown) {
  requirePcs(typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value));
  const time = Date.parse(value);
  requirePcs(Number.isFinite(time) && new Date(time).toISOString() === (value.includes(".") ? value : value.replace("Z", ".000Z")));
  return time;
}

// These are scheduling and rollback checks only. DCAP or the SDK must still
// verify these exact bytes against Intel's root for every new appraisal.
function inspect(entry: Download): Window {
  const { key, headers, minimum } = resource(entry.url);
  const bytes = Buffer.from(entry.body, "base64");
  requirePcs(bytes.length <= MAX_BODY && bytes.toString("base64") === entry.body && Number.isSafeInteger(entry.fetched));
  requirePcs(Object.keys(entry.headers).length === (headers.length ? 1 : 0) &&
    (!headers.length || headers.some(h => typeof entry.headers[h] === "string" && entry.headers[h]!.length > 0)));
  let issued: number, expires: number, edition: number;
  if (key === "root" || key === "platform" || key === "processor") {
    const list = AsnParser.parse(bytes, CertificateList).tbsCertList;
    const numbers = list.crlExtensions?.filter(e => e.extnID === "2.5.29.20");
    requirePcs(list.nextUpdate && numbers?.length === 1);
    issued = list.thisUpdate.getTime().getTime();
    expires = list.nextUpdate.getTime().getTime();
    edition = AsnParser.parse(numbers[0]!.extnValue, CRLNumber).value;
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

function current(entry: Entry, now: number) {
  return entry.fetched <= now && now - entry.fetched < REFRESH && now < entry.expires;
}

function compare(entry: Entry, previous?: Entry) {
  if (previous) requirePcs(entry.edition >= previous.edition && entry.issued >= previous.issued);
}

function directory() {
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".cache"), "pi-tee", "intel-pcs");
}

async function read(dir: string) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const info = await lstat(dir);
  requirePcs(info.isDirectory() && (info.mode & 0o077) === 0 && process.getuid && info.uid === process.getuid());
  const path = join(dir, "v1.json");
  const file = await lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  const entries = new Map<string, Entry>();
  if (!file) return entries;
  requirePcs(file.isFile() && file.nlink === 1 && file.uid === info.uid && (file.mode & 0o077) === 0 && file.size <= MAX_FILE);
  const data = JSON.parse(await readFile(path, "utf8"));
  requirePcs(Array.isArray(data) && data.length > 0 && data.length <= MAX_ENTRIES);
  for (const entry of data) {
    const { key } = resource(entry.url);
    requirePcs(!entries.has(key));
    const { edition, issued, expires } = inspect(entry);
    requirePcs(edition === entry.edition && issued === entry.issued && expires === entry.expires);
    entries.set(key, entry);
  }
  return entries;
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
  private readonly dir: string;
  private readonly now: () => number;
  private readonly signal: AbortSignal;
  private snapshot?: ReturnType<typeof read>;
  private readonly used = new Map<string, Entry>();

  constructor(options: { signal: AbortSignal; directory?: string; now?: () => number }) {
    this.signal = options.signal;
    this.dir = options.directory ?? directory();
    this.now = options.now ?? Date.now;
  }

  async get(url: string, load?: () => Promise<Response>) {
    this.signal.throwIfAborted();
    // Contrast can request a particular evaluation number. Match that selector
    // for byte reuse, but share the rollback floor across all variants.
    const { key, minimum } = resource(url);
    const staged = this.used.get(key);
    if (staged) {
      requirePcs(resource(staged.url).minimum === minimum && current(staged, this.now()));
      return new Response(Buffer.from(staged.body, "base64"), { headers: staged.headers });
    }
    const previous = (await (this.snapshot ??= read(this.dir))).get(key);
    this.signal.throwIfAborted();
    let entry = previous;
    if (!entry || resource(entry.url).minimum !== minimum || !current(entry, this.now())) {
      const data = await (load ? download(url, load, this.signal) : withAbort(shared(url), this.signal));
      const fresh = { ...data, fetched: this.now() };
      entry = { ...fresh, ...inspect(fresh) };
      compare(entry, previous);
    }
    requirePcs(current(entry, this.now()) && !this.used.has(key));
    this.used.set(key, entry);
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

  /** Only after manufacturer authentication. Serialize compare-and-replace across
   * processes; never evict a floor, even if its corresponding bytes expired. */
  async commit() {
    if (!this.used.size) return;
    const lock = join(this.dir, "writing");
    for (let attempt = 0; ; attempt++) {
      this.signal.throwIfAborted();
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST" || attempt >= 100) throw error;
        await delay(20, undefined, { signal: this.signal });
      }
    }
    try {
      const latest = await read(this.dir);
      this.signal.throwIfAborted();
      let changed = false;
      for (const [key, entry] of this.used) {
        requirePcs(current(entry, this.now()));
        const previous = latest.get(key);
        compare(entry, previous);
        if (!previous || previous.fetched < entry.fetched || previous.edition < entry.edition || previous.issued < entry.issued) {
          latest.set(key, entry);
          changed = true;
        }
      }
      if (changed) {
        const bytes = JSON.stringify([...latest.values()]);
        requirePcs(latest.size <= MAX_ENTRIES && Buffer.byteLength(bytes) <= MAX_FILE);
        const tmp = join(this.dir, randomBytes(16).toString("hex") + ".tmp");
        try {
          await writeFile(tmp, bytes, { flag: "wx", mode: 0o600, flush: true });
          await rename(tmp, join(this.dir, "v1.json"));
        } finally { await rm(tmp, { force: true }); }
      }
    } finally { await rmdir(lock); }
    this.signal.throwIfAborted();
    for (const entry of this.used.values()) requirePcs(current(entry, this.now()));
  }
}
