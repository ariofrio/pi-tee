import { createHash, randomInt } from "node:crypto";
import { constants, type Stats } from "node:fs";
import { lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join, resolve, sep } from "node:path";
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
  const info = await lstat(dir.path);
  return info.isDirectory() && info.dev === dir.dev && info.ino === dir.ino &&
    info.uid === process.getuid!() && !(info.mode & 0o077);
}

export async function proofDirectory(injected: boolean, directory?: string) {
  if (process.platform === "win32" || !process.getuid || !constants.O_NOFOLLOW || (!directory && injected)) return;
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

async function read(dir: Directory | undefined, name: string) {
  if (!dir) return;
  try {
    if (!await current(dir)) return;
    const path = join(dir.path, name);
    const before = await lstat(path);
    if (!safe(before) || before.size > limit) return;
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      if (!safe(info) || info.dev !== before.dev || info.ino !== before.ino || info.size > limit) return;
      const bytes = Buffer.alloc(info.size);
      if ((await file.read(bytes)).bytesRead === info.size) return bytes;
    } finally { await file.close(); }
  } catch { return; }
}

async function replace(dir: Directory | undefined, name: string, bytes: Buffer, signal: AbortSignal) {
  if (!dir || bytes.length > limit || signal.aborted) return;
  try {
    if (!await current(dir)) return;
    const path = join(dir.path, name);
    const old = await stat(path);
    if (old && !safe(old)) return;
    // Exclusive creation assigns a private staging slot. Never unlink a
    // competing writer's file, even if it appears abandoned.
    const start = randomInt(8);
    for (let i = 0; i < 8; i++) {
      const temp = join(dir.path, (start + i) % 8 + ".tmp");
      const file = await open(temp, "wx", 0o600).catch((e: NodeJS.ErrnoException) => {
        if (e.code !== "EEXIST") throw e;
      });
      if (!file) continue;
      try {
        try { await file.writeFile(bytes); } finally { await file.close(); }
        signal.throwIfAborted();
        await rename(temp, path);
      } catch { await rm(temp, { force: true }); }
      return;
    }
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
    const now = Date.now();
    for (const bytes of [this.memory.get(name), await read(this.dir, name)]) {
      const until = Number(bytes?.toString());
      if (until > now && until <= now + 3600000) throw new RestBackoff();
    }
    this.signal.throwIfAborted();
    const response = await fetch(input, init);
    if (response.status === 403 || response.status === 429 || response.headers.get("x-ratelimit-remaining") === "0") {
      const reset = response.headers.get("x-ratelimit-remaining") === "0" ? Number(response.headers.get("x-ratelimit-reset")) * 1000 : 0;
      const retry = Number(response.headers.get("retry-after")) * 1000;
      const time = Math.min(now + 3600000, Math.max(now + (retry > 0 ? retry : 1000), reset > now ? reset : now + 60000));
      const bytes = Buffer.from(String(time));
      this.memory.set(name, bytes);
      await replace(this.dir, name, bytes, this.signal);
    }
    return response;
  }
}
