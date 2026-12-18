import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, readFile, rename, rm, utimes, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { compileVerifiedWasm, fetchUpstream, readBoundedBody, runWasiCommand, TeeError } from "pi-tee-core";
import { RELEASE_ARTIFACTS } from "./release-artifacts.js";

const repo = "edgelesssys/privatemode-public";
const api = "https://api.github.com/repos/" + repo;
const unavailable = "TEE_MANIFEST_RELEASE_UNAVAILABLE";
const rejected = "TEE_MANIFEST_RELEASE_REJECTED";
const limit = 2 * 1024 * 1024;
type Signed = { tag: string; id: string };

let modulePromise: Promise<WebAssembly.Module> | undefined;
async function verify(bundle: unknown, digest: string, signal: AbortSignal): Promise<Signed | undefined> {
  if (!bundle || typeof bundle !== "object") return;
  modulePromise ??= readFile(new URL("../wasm/github-release-verifier.wasm.gz", import.meta.url)).then(bytes =>
    compileVerifiedWasm(new Uint8Array(gunzipSync(bytes, { maxOutputLength: 64 * 1024 * 1024 })),
      RELEASE_ARTIFACTS["github-release-verifier.wasm"]));
  const result = await runWasiCommand(await modulePromise, {
    args: ["github-release-verifier", digest], env: { TZ: "UTC" }, signal,
    stdin: Buffer.from(JSON.stringify(bundle)), maxStdout: 256, timeoutMs: 30000,
  });
  if (result.code !== 0) return;
  const signed = JSON.parse(Buffer.from(result.stdout).toString());
  if (typeof signed?.tag === "string" && /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(signed.tag) &&
      typeof signed.id === "string" && /^[1-9][0-9]{0,15}$/.test(signed.id)) return signed;
}

// Anonymous visibility and immutability are additional requirements, not
// substitutes for the signed release identity and asset digest.
export function assertPublished(info: any, signed: Signed, digest: string) {
  const assets = Array.isArray(info?.assets) ? info.assets.filter((a: any) => a?.name === "manifest.json") : [];
  if (info?.immutable !== true || info.draft !== false || !Number.isSafeInteger(info.id) ||
      String(info.id) !== signed.id || info.tag_name !== signed.tag || assets.length !== 1 ||
      assets[0].digest !== "sha256:" + digest) throw new TeeError(rejected);
}

export function defaultDirectory() {
  if (process.platform === "win32" || typeof process.getuid !== "function" ||
      !isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite")) return undefined;
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".cache"), "pi-tee", "privatemode-releases");
}

async function cached(path: string) {
  const info = await lstat(path).catch(error => {
    if (error.code !== "ENOENT") throw error;
  });
  if (!info) return;
  if (!info.isFile() || info.uid !== process.getuid!() || (info.mode & 0o077) || info.size > limit * 2) throw new TeeError(rejected);
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const current = await file.stat();
    if (current.dev !== info.dev || current.ino !== info.ino || current.size > limit * 2) throw new TeeError(rejected);
    return JSON.parse(await file.readFile("utf8"));
  } finally { await file.close(); }
}

// Like the Intel PCS cache, use an empty SQLite file for a process-released
// lock. Unlike a PCS commit, a competing discovery must not wait or retry.
// Keep the cooldown in a separate file so it survives transaction rollback.
async function lockDiscovery(dir: string) {
  const path = join(dir, "discovery.sqlite");
  await writeFile(path, "", { flag: "wx", mode: 0o600 }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "EEXIST") throw error;
  });
  const info = await lstat(path);
  if (!info.isFile() || info.nlink !== 1 || info.size !== 0 || info.uid !== process.getuid!() ||
      (info.mode & 0o077)) throw new TeeError(rejected);
  const Database: typeof import("node:sqlite").DatabaseSync = process.versions.bun
    ? (await import("bun:sqlite" as string)).Database : (await import("node:sqlite")).DatabaseSync;
  const db = new Database(path);
  try {
    db.exec("PRAGMA busy_timeout=0");
    db.exec("BEGIN EXCLUSIVE");
    return db;
  } catch {
    db.close();
    throw new TeeError(unavailable);
  }
}

// At most two anonymous API calls per cold discovery. Share a two-minute
// cooldown across Pi processes, even on a 404 during rollout. No retries.
// Without POSIX ownership checks or built-in SQLite, keep evidence in memory only.
let memory: { digest: string; bundle: unknown; release: unknown } | undefined;
let nextDiscovery = 0;
async function reserve(dir: string | undefined) {
  if (!dir) {
    if (Date.now() < nextDiscovery) throw new TeeError(unavailable);
    nextDiscovery = Date.now() + 120000;
    return;
  }
  const path = join(dir, "discovery");
  const last = await lstat(path).catch(error => {
    if (error.code !== "ENOENT") throw error;
  });
  if (last) {
    if (!last.isFile() || last.mtimeMs + 120000 > Date.now()) throw new TeeError(unavailable);
    const now = new Date();
    await utimes(path, now, now);
  } else {
    await writeFile(path, "", { flag: "wx", mode: 0o600 });
  }
}

export async function verifyManifestRelease(
  digest: string, signal: AbortSignal, injectedFetch?: typeof globalThis.fetch,
  directory = injectedFetch ? undefined : defaultDirectory(),
): Promise<string> {
  const persistent = !injectedFetch || !!directory;
  let lock: Awaited<ReturnType<typeof lockDiscovery>> | undefined;
  const url = (tag: string) => `https://github.com/${repo}/releases/tag/${tag}`;
  async function get(path: string) {
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const response = await (injectedFetch ?? globalThis.fetch)(input, init);
      if (persistent && (response.headers.get("x-ratelimit-remaining") === "0" || response.status === 429)) {
        const now = Date.now();
        const until = Math.max(Number(response.headers.get("x-ratelimit-reset")) * 1000,
          now + Number(response.headers.get("retry-after")) * 1000);
        if (Number.isFinite(until) && until > now + 120000) {
          if (directory) await utimes(join(directory, "discovery"), new Date(), new Date(until - 120000));
          else nextDiscovery = until;
        }
        // Even a successful first response can exhaust the shared quota.
        if (response.ok && path.startsWith("/attestations/")) {
          await response.body?.cancel();
          throw new TeeError(unavailable);
        }
      }
      return response;
    };
    const response = await fetchUpstream(fetch, api + path, {
      signal, redirect: "error", credentials: "omit", headers: { Accept: "application/vnd.github+json" },
    }, "evidence", unavailable);
    if (response.redirected || (response.url && response.url !== api + path)) throw new TeeError(rejected);
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, limit, signal)));
  }
  try {
    signal.throwIfAborted();
    if (!/^[a-f0-9]{64}$/.test(digest)) throw new TeeError(rejected);
    const path = directory && join(directory, digest);
    if (directory && path) {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      const info = await lstat(directory);
      if (!info.isDirectory() || info.uid !== process.getuid!() || (info.mode & 0o077)) throw new TeeError(rejected);
      try {
        const entry = await cached(path);
        if (entry !== undefined) {
          const signed = await verify(entry?.bundle, digest, signal);
          if (!signed) throw new TeeError(rejected);
          assertPublished(entry.release, signed, digest);
          return url(signed.tag);
        }
      } catch (error) {
        signal.throwIfAborted();
        await rm(path, { force: true }).catch(() => {});
        throw error;
      }
    }
    if (!directory && persistent && memory?.digest === digest) {
      const entry = memory;
      const signed = await verify(entry.bundle, digest, signal);
      if (!signed) throw new TeeError(rejected);
      assertPublished(entry.release, signed, digest);
      return url(signed.tag);
    }
    // Serialize the expired-marker check, renewal and any later rate-limit
    // reset across processes. A competing miss fails closed; hits never lock.
    if (directory) lock = await lockDiscovery(directory);
    if (persistent) await reserve(directory);
    const page = await get(`/attestations/sha256:${digest}?predicate_type=release&per_page=100`);
    if (!Array.isArray(page?.attestations) || page.attestations.length > 100) throw new TeeError(rejected);
    if (!page.attestations.length) throw new TeeError(unavailable);
    // Bound untrusted work even if the API supplies many unrelated bundles.
    for (const candidate of page.attestations.slice(0, 8)) {
      const bundle = candidate?.bundle;
      const signed = await verify(bundle, digest, signal);
      if (!signed) continue;
      const info = await get("/releases/tags/" + signed.tag);
      assertPublished(info, signed, digest);
      const release = { id: info.id, tag_name: info.tag_name, immutable: info.immutable, draft: info.draft,
        assets: [{ name: "manifest.json", digest: "sha256:" + digest }] };
      if (path) {
        const temporary = path + "." + randomUUID();
        try {
          await writeFile(temporary, JSON.stringify({ bundle, release }), { flag: "wx", mode: 0o600 });
          await rename(temporary, path);
        } finally { await rm(temporary, { force: true }); }
      } else if (persistent) memory = { digest, bundle, release };
      return url(signed.tag);
    }
    throw new TeeError(rejected);
  } catch (error) {
    signal.throwIfAborted();
    throw error instanceof TeeError ? error : new TeeError(rejected);
  } finally {
    lock?.close();
  }
}
