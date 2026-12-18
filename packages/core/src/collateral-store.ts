import { AsnParser } from "@peculiar/asn1-schema";
import { CertificateList, CRLNumber } from "@peculiar/asn1-x509";
import { createHash } from "node:crypto";
import { lstat, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { TeeError } from "./policy.js";

const REFRESH = 3600000;
const MAX_FILE = 8 * 1024 * 1024;
const MAX_ENTRIES = 128;
const MAX_FLOORS = 64 * 1024;

export function requireCollateral(ok: unknown): asserts ok {
  if (!ok) throw new TeeError("TEE_CPU_POLICY_REJECTED");
}

export type Download = { url: string; body: string; headers: Record<string, string>; fetched: number };
type Window = { issued: number; expires: number; edition: number };
type Entry = Download & Window;
type Receipt = Pick<Entry, "issued" | "edition" | "fetched"> & { digest: string };

export interface StoreOptions { signal: AbortSignal; directory?: string; now?: () => number }
interface Authority {
  name: string;
  selector(url: string): string;
  inspect(entry: Download): Window;
}

export function crlWindow(bytes: Uint8Array): Window {
  const list = AsnParser.parse(bytes, CertificateList).tbsCertList;
  const numbers = list.crlExtensions?.filter(e => e.extnID === "2.5.29.20");
  requireCollateral(list.nextUpdate && numbers?.length === 1);
  const issued = list.thisUpdate.getTime().getTime();
  const expires = list.nextUpdate.getTime().getTime();
  const edition = AsnParser.parse(numbers[0]!.extnValue, CRLNumber).value;
  return { issued, expires, edition };
}

function current(entry: Entry, now: number) {
  return entry.fetched <= now && now - entry.fetched < REFRESH && now < entry.expires;
}

function compare(entry: Entry, previous?: Receipt) {
  if (previous) requireCollateral(entry.edition >= previous.edition && entry.issued >= previous.issued);
}

function directory(name: string) {
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".cache"), "pi-tee", name);
}

async function privateFile(path: string) {
  const file = await lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  if (file) requireCollateral(file.isFile() && file.nlink === 1 && file.uid === process.getuid!() && (file.mode & 0o077) === 0);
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

async function read(dir: string, { selector, inspect }: Authority) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const info = await lstat(dir);
  requireCollateral(info.isDirectory() && (info.mode & 0o077) === 0 && info.uid === process.getuid!());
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
  requireCollateral((await privateFile(path))?.size === 0);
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

/** One appraisal. Commit only inputs already authenticated; further inputs can be staged afterwards. */
export class CollateralStore {
  private readonly dir?: string;
  private readonly now: () => number;
  private readonly signal: AbortSignal;
  private snapshot?: ReturnType<typeof read>;
  private readonly used = new Map<string, Entry>();

  constructor(private readonly authority: Authority, options: StoreOptions) {
    this.signal = options.signal;
    if (process.platform !== "win32" && typeof process.getuid === "function" &&
        isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite")) {
      this.dir = options.directory ?? directory(authority.name);
    }
    this.now = options.now ?? Date.now;
  }

  async get(url: string, load: () => Promise<Download>) {
    this.signal.throwIfAborted();
    const { selector, inspect } = this.authority;
    const key = selector(url);
    const staged = this.used.get(key);
    if (staged) {
      requireCollateral(current(staged, this.now()));
      return staged;
    }
    const snapshot = this.dir ? await (this.snapshot ??= read(this.dir, this.authority)) : undefined;
    this.signal.throwIfAborted();
    let entry = snapshot?.entries.get(key);
    if (!entry || !current(entry, this.now())) {
      const fresh = await load();
      requireCollateral(fresh.url === url);
      entry = { ...fresh, ...inspect(fresh) };
    }
    compare(entry, snapshot?.floors.get(key));
    requireCollateral(current(entry, this.now()) && !this.used.has(key) && this.used.size < MAX_ENTRIES);
    this.used.set(key, entry);
    return entry;
  }

  /** Only after manufacturer authentication. Serialize compare-and-replace across
   * processes; never evict a floor, even if its corresponding bytes expired. */
  async commit() {
    if (!this.used.size) return;
    if (this.dir) {
      const writer = await lock(this.dir, this.signal);
      try {
        const { entries, floors } = await read(this.dir, this.authority);
        this.signal.throwIfAborted();
        let changed = false;
        for (const [key, entry] of this.used) {
          requireCollateral(current(entry, this.now()));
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
          requireCollateral(floors.size <= MAX_ENTRIES && Buffer.byteLength(state) <= MAX_FLOORS);
          await replace(this.dir, "floors.json", state);
          await replace(this.dir, "mirror.json", state);
          await replace(this.dir, "v1.json", bytes);
        }
      } finally { writer.close(); }
    }
    this.signal.throwIfAborted();
    for (const entry of this.used.values()) requireCollateral(current(entry, this.now()));
  }
}
