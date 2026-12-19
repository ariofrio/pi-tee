import { createHash } from "node:crypto";
import { constants, type Stats, writeFileSync } from "node:fs";
import { lstat, mkdir, open, rename, rm, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { homedir } from "node:os";
import { isAbsolute, join, resolve, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { TeeError } from "pi-tee-core";

export type Source = { commit: string; tree: string };
export type Witness = { tag: string; digest: string; source: Source; attestations: string; blob: string };
const slots = { engine: 8, guest: 8, witness: 64 };
type Role = keyof typeof slots;
const limit = 512 * 1024;
const hash = (s: string) => createHash("sha256").update(s).digest("hex");

// Slots bound even an interrupted writer's footprint. A collision can only
// evict a hint: match the entire selector and authenticate every hit in WASM.
function slot(role: Role, key: string) {
  return role + "-" + (parseInt(key.slice(0, 2), 16) % slots[role]);
}

async function stat(path: string) {
  return lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
}

type Directory = { path: string; dev: number; ino: number };
async function current(dir: Directory) {
  const info = await stat(dir.path);
  return info?.isDirectory() && info.dev === dir.dev && info.ino === dir.ino &&
    info.uid === process.getuid!() && !(info.mode & 0o077);
}

export async function proofDirectory(injected: boolean, directory?: string) {
  if (process.platform === "win32" || !process.getuid || !constants.O_NOFOLLOW || (!directory && injected) ||
      !isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite")) return;
  try {
    const xdg = process.env.XDG_CACHE_HOME;
    const dir = directory ?? join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".cache"), "pi-tee", "tinfoil-v3");
    if (!isAbsolute(dir) || resolve(dir) !== dir || dir === sep) return;
    // Don't create a subdirectory through a symlink or an untrusted parent.
    let path: string = sep;
    const uid = process.getuid();
    for (const part of dir.slice(1).split(sep)) {
      path = join(path, part);
      let info = await stat(path);
      if (!info) {
        await mkdir(path, { mode: 0o700 }).catch((e: NodeJS.ErrnoException) => {
          if (e.code !== "EEXIST") throw e;
        });
        info = await lstat(path);
      }
      if (!info.isDirectory() || (info.uid !== uid && info.uid !== 0) || (info.mode & 0o022)) return;
      if (path === dir && info.uid === uid && !(info.mode & 0o077)) return { path, dev: info.dev, ino: info.ino };
    }
  } catch { return; }
}

function safe(file: Stats) {
  return file.isFile() && file.nlink === 1 && file.uid === process.getuid!() && (file.mode & 0o077) === 0;
}

// Ordinary proofs can miss on a race. For a REST guard, a displaced
// inode is not evidence of an absent deadline: reopen the published name.
async function read(dir: Directory | undefined, name: string, guard?: AbortSignal) {
  if (!dir) return;
  const path = join(dir.path, name);
  for (let attempt = 0; attempt < (guard ? 3 : 1); attempt++) {
    guard?.throwIfAborted();
    try {
      if (!await current(dir)) return;
      const before = await stat(path);
      if (!before) return;
      if (before.nlink === 0) continue;
      if (!safe(before) || before.size > limit) return;
      const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const info = await file.stat();
        if (info.nlink === 0 || info.dev !== before.dev || info.ino !== before.ino) continue;
        if (!safe(info) || info.size > limit) return;
        const bytes = Buffer.alloc(info.size);
        if ((await file.read(bytes)).bytesRead !== info.size) continue;
        if (guard) {
          // Keep the descriptor open through revalidation to prevent inode reuse.
          const after = await stat(path);
          if (!after || after.nlink === 0 || after.dev !== info.dev || after.ino !== info.ino) continue;
          if (!safe(after)) return;
          if (after.size !== info.size) continue;
        }
        return bytes;
      } finally { await file.close(); }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return;
    }
  }
  if (guard) {
    guard.throwIfAborted();
    throw new RestBackoff();
  }
}

// As in the collateral store, an empty SQLite file supplies a kernel lock
// shared by Node and Bun. Never hold it across network or verification work.
async function lock(dir: Directory, signal: AbortSignal) {
  const path = join(dir.path, "writer.lock");
  // Finish creating and closing the inode before any local SQLite lock:
  // closing another descriptor on that inode releases POSIX process locks.
  try { writeFileSync(path, "", { flag: "wx", mode: 0o600 }); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; }
  const info = await lstat(path);
  if (!safe(info) || info.size !== 0) return;
  for (const suffix of ["-journal", "-wal", "-shm"]) if (await stat(path + suffix)) return;
  const Database: typeof import("node:sqlite").DatabaseSync = process.versions.bun
    ? (await import("bun:sqlite" as string)).Database : (await import("node:sqlite")).DatabaseSync;
  const db = new Database(path);
  try {
    // BEGIN EXCLUSIVE on an empty file can otherwise create a journal
    // that survives SIGKILL. We never write SQLite data.
    db.exec("PRAGMA busy_timeout=0");
    for (let attempt = 0; ; attempt++) {
      signal.throwIfAborted();
      try {
        db.exec("PRAGMA journal_mode=MEMORY");
        db.exec("BEGIN EXCLUSIVE");
        const locked = await lstat(path);
        if (!safe(locked) || locked.dev !== info.dev || locked.ino !== info.ino) throw Error();
        return db;
      } catch (error) {
        const { errcode, code } = error as { errcode?: number; code?: string };
        if ((errcode !== 5 && code !== "SQLITE_BUSY") || attempt >= 100) throw error;
        await delay(10, undefined, { signal });
      }
    }
  } catch (error) { db.close(); throw error; }
}

async function replace(dir: Directory | undefined, name: string, bytes: Buffer, signal: AbortSignal,
  merge?: (previous?: Buffer) => Buffer) {
  if (!dir || bytes.length > limit || signal.aborted) return;
  try {
    if (!await current(dir)) return;
    const writer = await lock(dir, signal);
    if (!writer) return;
    try {
      if (!await current(dir)) return;
      const path = join(dir.path, name);
      const old = await stat(path);
      if (old && !safe(old)) return;
      if (merge && old) {
        const previous = await read(dir, name);
        if (!previous) return;
        bytes = merge(previous);
        if (bytes.equals(previous)) return;
      }
      // Only this lock's owner uses pending.tmp. An existing regular file
      // was abandoned. Older numbered staging files may still be active.
      const temp = join(dir.path, "pending.tmp");
      const pending = await stat(temp);
      if (pending) {
        if (!safe(pending)) return;
        await rm(temp);
      }
      signal.throwIfAborted();
      await writeFile(temp, bytes, { flag: "wx", mode: 0o600 });
      signal.throwIfAborted();
      if (await current(dir) && safe(await lstat(temp))) {
        signal.throwIfAborted();
        await rename(temp, path);
      }
    } finally { writer.close(); }
  } catch { /* Best effort only; no security state depends on disk. */ }
}

// Project *after* verification of the original JSON (including duplicate-key
// checks). Never cache GitHub response wrappers, URLs or the worker envelope.
const decode = (encoded: string) => JSON.parse(Buffer.from(encoded, "base64").toString("utf8"));
function encode(value: object, fields?: string[]) {
  const text = JSON.stringify(value, fields);
  if (text.includes("?") && /https?:\/\//i.test(text)) throw Error();
  return Buffer.from(text).toString("base64");
}

function sourceProof(source: Source): Source {
  const c = decode(source.commit), t = decode(source.tree);
  const person = (p: Record<string, string>) => p && ({ name: p.name, email: p.email, date: p.date });
  const { signature, payload } = c.verification ?? {};
  const body = signature || payload ? { verification: { signature, payload } } :
    { author: person(c.author), committer: person(c.committer), message: c.message };
  return {
    commit: encode({ sha: c.sha, tree: { sha: c.tree.sha }, parents: c.parents?.map(({ sha }: { sha: string }) => ({ sha })), ...body }),
    tree: encode({ sha: t.sha, truncated: t.truncated, tree: t.tree?.map(({ path, mode, type, sha }: Record<string, string>) =>
      ({ path, mode, type, sha })) }),
  };
}

function witnessProof(w: Witness): Witness {
  const blob = Buffer.from(w.blob, "base64").toString("utf8");
  if (blob.includes("?") && /https?:\/\//i.test(blob)) throw Error();
  const bundle = decode(w.attestations).attestations?.[0]?.bundle;
  return { tag: w.tag, digest: w.digest, source: sourceProof(w.source), blob: w.blob,
    attestations: encode({ attestations: [{ bundle }] }, ["attestations", "bundle", "mediaType", "verificationMaterial", "certificate",
      "rawBytes", "timestampVerificationData", "rfc3161Timestamps", "signedTimestamp", "tlogEntries", "logIndex", "logId",
      "keyId", "kindVersion", "kind", "version", "integratedTime", "inclusionPromise", "signedEntryTimestamp",
      "inclusionProof", "rootHash", "treeSize", "hashes", "checkpoint", "envelope", "canonicalizedBody",
      "dsseEnvelope", "payload", "payloadType", "signatures", "sig", "keyid"]) };
}

const maxBackoff = 3600000;
function deadline(bytes: Buffer | undefined, now: number, since = now) {
  const value = Number(bytes?.toString());
  return Number.isSafeInteger(value) && value > since && value <= now + maxBackoff ? value : 0;
}

export class RestBackoff extends TeeError {
  constructor() { super("TEE_PUBLIC_ARTIFACT_UNAVAILABLE"); }
}

export class ProofStore {
  constructor(private dir: Directory | undefined, private memory: Map<string, Buffer>, private signal: AbortSignal) {}

  async get(role: Role, selector: string) {
    const key = hash(selector), name = slot(role, key);
    const bytes = this.memory.get(name) ?? await read(this.dir, name);
    if (!bytes) return;
    try {
      const stored = JSON.parse(bytes.toString("utf8"));
      if (stored.key === key) return stored.proof;
    } catch { /* A malformed entry is a miss. */ }
  }

  async publish(role: Role, selector: string, input: Source | Witness) {
    try {
      const key = hash(selector), name = slot(role, key);
      const proof = "source" in input ? witnessProof(input) : sourceProof(input);
      const bytes = Buffer.from(JSON.stringify({ key, proof }));
      if (bytes.length > limit || this.signal.aborted) return;
      this.memory.set(name, bytes);
      await replace(this.dir, name, bytes, this.signal);
    } catch { /* A new encoding may verify but not be cacheable. */ }
  }

  // A bounded backoff is a delivery constraint only, never evidence. Check
  // it on REST misses, not when an authenticated proof can be reverified.
  async github(fetch: typeof globalThis.fetch, input: string | URL | Request, init?: RequestInit) {
    const name = "rest-reset";
    // Don't spend quota if the old deadline expires while closing the
    // descriptor: a longer deadline may already have replaced it.
    const started = Date.now();
    const disk = await read(this.dir, name, this.signal);
    this.signal.throwIfAborted();
    const now = Date.now();
    const active = Math.max(deadline(this.memory.get(name), now), deadline(disk, now, started));
    if (active) {
      this.memory.set(name, Buffer.from(String(active)));
      throw new RestBackoff();
    }
    const response = await fetch(input, init);
    const received = Date.now();
    const exhausted = response.headers.get("x-ratelimit-remaining") === "0";
    if (response.status === 403 || response.status === 429 || exhausted) {
      const reset = exhausted ? Number(response.headers.get("x-ratelimit-reset")) * 1000 : 0;
      const retry = Number(response.headers.get("retry-after")) * 1000;
      const until = Math.min(received + maxBackoff, Math.max(received + (retry > 0 ? Math.ceil(retry) : 1000),
        reset > received ? Math.ceil(reset) : received + 60000));
      // Parallel fetches can finish in either order. Merge immediately in
      // memory and again with the latest disk value under the writer lock.
      const merge = (previous?: Buffer) => {
        const at = Date.now();
        const longest = Math.max(until, deadline(this.memory.get(name), at), deadline(previous, at));
        const bytes = Buffer.from(String(longest));
        this.memory.set(name, bytes);
        return bytes;
      };
      await replace(this.dir, name, merge(), this.signal, merge);
    }
    return response;
  }
}
