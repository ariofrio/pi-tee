import { AsnParser } from "@peculiar/asn1-schema";
import { CertificateList, CRLNumber } from "@peculiar/asn1-x509";
import { createHash } from "node:crypto";
import { lstat, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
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
const MAX_FLOORS = 64 * 1024;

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
type Receipt = Pick<Entry, "issued" | "edition" | "fetched"> & { digest: string };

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

function compare(entry: Entry, previous?: Receipt) {
  if (previous) requirePcs(entry.edition >= previous.edition && entry.issued >= previous.issued);
}

function directory() {
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".cache"), "pi-tee", "intel-pcs");
}

async function privateFile(path: string) {
  const file = await lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  if (file) requirePcs(file.isFile() && file.nlink === 1 && file.uid === process.getuid!() && (file.mode & 0o077) === 0);
  return file;
}

async function readJson(path: string, limit: number) {
  const file = await privateFile(path);
  if (!file || file.size > limit) return;
  const text = await readFile(path, "utf8");
  try { return JSON.parse(text); } catch { return; }
}

function digest(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

// Keep receipts apart from disposable bodies. Checksums detect corruption, not
// a malicious account. Either copy survives a torn update or single-file restore.
async function receipts(path: string) {
  const data = await readJson(path, MAX_FLOORS);
  if (!Array.isArray(data?.items) || data.items.length > MAX_ENTRIES || data.checksum !== digest(data.items))
    return new Map<string, Receipt>();
  return new Map<string, Receipt>(data.items);
}

function newer(a: Pick<Entry, "edition" | "issued" | "fetched">, b: Receipt) {
  return a.edition > b.edition || (a.edition === b.edition &&
    (a.issued > b.issued || (a.issued === b.issued && a.fetched > b.fetched)));
}

async function read(dir: string) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const info = await lstat(dir);
  requirePcs(info.isDirectory() && (info.mode & 0o077) === 0 && info.uid === process.getuid!());
  const [primary, mirror, data] = await Promise.all([
    receipts(join(dir, "floors.json")), receipts(join(dir, "mirror.json")), readJson(join(dir, "v1.json"), MAX_FILE),
  ]);
  const floors = new Map(primary);
  for (const [key, receipt] of mirror) {
    const previous = floors.get(key);
    if (!previous || newer(receipt, previous)) floors.set(key, receipt);
  }
  const entries = new Map<string, Entry>();
  if (Array.isArray(data) && data.length <= MAX_ENTRIES) {
    for (const entry of data) {
      try {
        const key = selector(entry.url), hash = digest(entry);
        // Never reuse even signed bytes on a missing or inconsistent receipt.
        if (primary.get(key)?.digest !== hash || mirror.get(key)?.digest !== hash) continue;
        entries.set(key, { ...entry, ...inspect(entry) });
      } catch { /* malformed cache entry: fetch and authenticate again */ }
    }
  }
  return { entries, floors };
}

// Receipts survive expiry and eviction. Keep only reusable bodies, newest first.
function pack(entries: Map<string, Entry>, now: number) {
  const bodies: string[] = [];
  let remaining = MAX_FILE - 2; // array brackets
  for (const entry of [...entries.values()].filter(e => current(e, now)).sort((a, b) => b.fetched - a.fetched)) {
    const body = JSON.stringify(entry);
    const size = Buffer.byteLength(body) + (bodies.length ? 1 : 0);
    if (size > remaining) continue;
    bodies.push(body);
    remaining -= size;
  }
  return "[" + bodies.join(",") + "]";
}

async function replace(dir: string, name: string, bytes: string) {
  const tmp = join(dir, "pending.tmp");
  await rm(tmp, { force: true });
  await writeFile(tmp, bytes, { flag: "wx", mode: 0o600, flush: true });
  await rename(tmp, join(dir, name));
}

// An empty SQLite file supplies a kernel-released exclusive lock on both
// runtimes. Never unlink a lock held by a possibly slow or crashed peer.
async function lock(dir: string, signal: AbortSignal) {
  const path = join(dir, "writer.lock");
  await writeFile(path, "", { flag: "wx", mode: 0o600 }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "EEXIST") throw error;
  });
  requirePcs((await privateFile(path))?.size === 0);
  const Database: typeof import("node:sqlite").DatabaseSync = process.versions.bun
    ? (await import("bun:sqlite" as string)).Database : (await import("node:sqlite")).DatabaseSync;
  const db = new Database(path);
  try {
    db.exec("PRAGMA busy_timeout=0");
    for (let attempt = 0; ; attempt++) {
      signal.throwIfAborted();
      try { db.exec("BEGIN EXCLUSIVE"); return db; }
      catch (error) {
        const { errcode, code } = error as { errcode?: number; code?: string };
        if ((errcode !== 5 && code !== "SQLITE_BUSY") || attempt >= 100) throw error;
        await delay(20, undefined, { signal });
      }
    }
  } catch (error) { db.close(); throw error; }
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
  private readonly dir?: string;
  private readonly now: () => number;
  private readonly signal: AbortSignal;
  private snapshot?: ReturnType<typeof read>;
  private readonly used = new Map<string, Entry>();

  constructor(options: { signal: AbortSignal; directory?: string; now?: () => number }) {
    this.signal = options.signal;
    if (process.platform !== "win32" && typeof process.getuid === "function" &&
        isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite")) {
      this.dir = options.directory ?? directory();
    }
    this.now = options.now ?? Date.now;
  }

  async get(url: string, load?: () => Promise<Response>) {
    this.signal.throwIfAborted();
    // Standard and explicit evaluation-number queries can legitimately differ.
    const key = selector(url);
    const staged = this.used.get(key);
    if (staged) {
      requirePcs(current(staged, this.now()));
      return new Response(Buffer.from(staged.body, "base64"), { headers: staged.headers });
    }
    const snapshot = this.dir ? await (this.snapshot ??= read(this.dir)) : undefined;
    this.signal.throwIfAborted();
    let entry = snapshot?.entries.get(key);
    if (!entry || !current(entry, this.now())) {
      const data = await (load ? download(url, load, this.signal) : withAbort(shared(url), this.signal));
      const fresh = { ...data, fetched: this.now() };
      entry = { ...fresh, ...inspect(fresh) };
    }
    compare(entry, snapshot?.floors.get(key));
    requirePcs(current(entry, this.now()) && !this.used.has(key) && this.used.size < MAX_ENTRIES);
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
    if (this.dir) {
      const writer = await lock(this.dir, this.signal);
      try {
        const { entries, floors } = await read(this.dir);
        this.signal.throwIfAborted();
        let changed = false;
        for (const [key, entry] of this.used) {
          requirePcs(current(entry, this.now()));
          const previous = floors.get(key);
          compare(entry, previous);
          // A full table cannot learn a new selector. Never evict or bypass an
          // existing floor, including one committed while this quote was verified.
          if (!previous && floors.size >= MAX_ENTRIES) continue;
          if (!previous || !entries.has(key) || newer(entry, previous)) {
            const { edition, issued, fetched } = entry;
            floors.set(key, { edition, issued, fetched, digest: digest(entry) });
            entries.set(key, entry);
            changed = true;
          }
        }
        if (changed) {
          const items = [...floors], state = JSON.stringify({ items, checksum: digest(items) });
          const bytes = pack(entries, this.now());
          requirePcs(floors.size <= MAX_ENTRIES && Buffer.byteLength(state) <= MAX_FLOORS);
          await replace(this.dir, "floors.json", state);
          await replace(this.dir, "mirror.json", state);
          await replace(this.dir, "v1.json", bytes);
        }
      } finally { writer.close(); }
    }
    this.signal.throwIfAborted();
    for (const entry of this.used.values()) requirePcs(current(entry, this.now()));
  }
}
