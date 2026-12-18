import { createHash } from "node:crypto";
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { readBoundedBody, TeeError, type IsolationCriterion, type IsolationCriterionId } from "pi-tee-core";
import { defaultPersistentCacheDir, persistMetadata, privateDirectory } from "./public-build.js";
import { MAX_COMMIT_BYTES, MAX_TREE_BYTES } from "./guest-source.js";
export { verifyCommitObject, verifyTreeListing } from "./guest-source.js";

/**
 * Report-only isolation (I axis) for Tinfoil public workers. The guest's
 * cvmimage source commit arrives authenticated through its build provenance;
 * its git tree, checked against that commit hash, gives the blob id of each
 * file that defines confinement. A criterion keeps its reviewed status only
 * while every one of its files equals one reviewed revision; any change makes
 * it unknown. Lookups never delay a request: a request uses only a result
 * already verified in this process, and otherwise reports every criterion
 * unknown while one background lookup fills the cache. Review record: docs/evidence/tinfoil/2026-11-22-guest-confinement.md.
 */

/** The review assumed the configuration this runtime profile admits. */
export const CONFINEMENT_PROFILE = "tinfoil-vllm-v1";

const NFT = "image/rootfs/etc/nftables.conf", DAEMON = "image/rootfs/etc/docker/daemon.json", RESOLV = "image/rootfs/etc/resolv.conf";
const PASSWD = "image/rootfs/etc/passwd", FABRIC = "image/rootfs/usr/share/nvidia/nvswitch/fabricmanager.cfg";
const KERNEL = "kernel/config.d/10-tinfoil-cvm-policy.config", GOMOD = "tinfoil/go.mod";
const PID1 = "tinfoil/cmd/pid1/main.go", HARDENING = "tinfoil/internal/pid1/hardening/hardening.go";
const SECCOMP = "tinfoil/internal/pid1/hardening/seccomp_linux_amd64.go", FILESYSTEMS = "tinfoil/internal/pid1/hardening/filesystems_linux.go";
const SETUP = "tinfoil/internal/pid1/runtime/setup.go", CONTAINERS = "tinfoil/internal/containers/containers.go";
const CONTAINERS_MAIN = "tinfoil/cmd/containers/main.go", CONTAINER_FIREWALL = "tinfoil/internal/firewall/containers.go";
const INBOUND = "tinfoil/internal/firewall/inbound.go", CONTAINER_NET = "tinfoil/internal/containernet/network.go";
const SHIM_API = "tinfoil/cmd/shim/api.go", SHIM_MAIN = "tinfoil/cmd/shim/main.go", TUNNEL = "tinfoil/cmd/shim/tunnel.go", UPSTREAM = "tinfoil/cmd/shim/upstream.go";
const BEARER = "tinfoil/internal/auth/bearer.go", METRICS = "tinfoil/internal/metrics/metrics.go", CONFIG = "tinfoil/internal/config/config.go";
const KEY = "tinfoil/internal/key/key.go", ONLINE = "tinfoil/internal/key/online/verify.go";
const COLLATERAL_CLIENT = "tinfoil/internal/attestationmaterial/client.go", COLLATERAL_REQUEST = "tinfoil/internal/attestationmaterial/request.go";
const BOOT_CONFIG = "tinfoil/cmd/boot/config.go", CERT = "tinfoil/cmd/boot/cert.go", IDENTITY = "tinfoil/cmd/boot/identity.go", PATHS = "tinfoil/internal/boot/paths.go";
const EGRESS = "tinfoil/internal/egress/egress.go", EGRESS_MAIN = "tinfoil/cmd/egress/main.go";
const CONTAINERS_FIREWALL_SETUP = "tinfoil/internal/containers/firewall.go", NFT_APPLY = "tinfoil/internal/firewall/nft.go";
const BOOT = (name: string) => `tinfoil/cmd/boot/${name}.go`;
const ATTESTATION_SOCKET = "tinfoil/cmd/shim/attestation_socket.go", CONFIG_BOUNDS = "tinfoil/internal/config/bounds.go";
const TOPOLOGY = "tinfoil/internal/device/topology.go", SECRET_HANDOFF = "tinfoil/internal/secretstore/handoff.go";
const PROMETHEUS = "tinfoil/internal/metrics/prometheus.go", COLLATERALS = "tinfoil/cmd/shim/collaterals.go";
/** Every reader of the unmeasured external configuration, and its loader. */
const EXTERNAL_CONFIG = [GOMOD, ...["auth", "auth_custom", "cert", "config", "cpuattest", "identity", "keyserver", "main", "models", "secrets", "volumes", "network_ready"].map(BOOT),
  CONTAINERS_MAIN, SHIM_API, SHIM_MAIN, ATTESTATION_SOCKET, COLLATERALS, PATHS, CONFIG_BOUNDS, CONFIG, CONTAINERS, TOPOLOGY, METRICS, PROMETHEUS, SECRET_HANDOFF];

export interface ConfinementReview {
  /** Reviewed source revisions: blob id per path, or null where the path was absent. */
  revisions: readonly { commit: string; blobs: Readonly<Record<string, string | null>> }[];
  criteria: readonly { id: IsolationCriterionId; paths: readonly string[]; status: "meets" | "partial" | "fails"; detail: string }[];
}

const shared = {
  [NFT]: "0a79f2944ce0120dc3d0edc3e980376ffa7f5cb8", [DAEMON]: "b446345c81465a204b3c93a50e55ed8874697a98",
  [RESOLV]: "0b030bf9b6ff1f9340f48a81616573042611fbe3", [PASSWD]: "cf8388492aae5e45011fbc02af6cd762e4006a8e",
  [FABRIC]: "73b80b0b7cbcbb5ecded2b893ba5f8c8e59dcf71", [CERT]: "25f310b986e51c9e920f0c12697f358255ca3f39",
  [BOOT_CONFIG]: "3eeec248cf1574c68ace1b7d493fad5e00870130", [IDENTITY]: "b16003c8bfa3dd7f8b3bacc625c95f013b383be0",
  [CONTAINERS_MAIN]: "572bb96d8df787de16f8027e5004f74bd95b6607", [EGRESS_MAIN]: "44ad99b9405b54046268513d5f8e979c70b72be5",
  [TUNNEL]: "0d9a0bc82cae71dd58c9b0cc48c01a00aa4bf03e", [UPSTREAM]: "f134394d3a259650bba56a6c719b342872e974f7",
  [BEARER]: "410a47829cb5e0793cbd1ca43d48ee4f3d39bd50", [PATHS]: "0f798824f625a5ea14fe0ba9e61b729a0640ec09",
  [CONFIG]: "ee976827d8df1379a474c862953b7304f2b1b49e", [CONTAINER_NET]: "eba45ec8d2d4479831f2a68979059ae31da5fc46",
  [CONTAINERS]: "397219af683457f0208976a451b50461cda3c399", [EGRESS]: "b8a6c59cdfa7e38a9e7f855ebcc477964b9cb70a",
  [CONTAINER_FIREWALL]: "624a819ce8c26ebb5de4fbe5c55eeeda6ba498e8", [INBOUND]: "c0eb5b7c4a04ec79a85dc7f2a1000be451eaa77f",
  [METRICS]: "54e00c7bcc1d5bceff41ac24b39e7ede2f434287", [FILESYSTEMS]: "a01b6c90f906679f4f9be8d7692c4fde67b70997",
  [HARDENING]: "4fcb70b3c6478e81731c0679186d73b16310380c", [SECCOMP]: "ec2535718c3beb51a4dd35fcdbeabac5d2f41b19",
  [SETUP]: "07af18bc98b5d2e5464b8c41d7dab2701937e914",
  [CONTAINERS_FIREWALL_SETUP]: "f2cb8b548b48ca1ccd0eaf81dc37c4a010bbb095", [NFT_APPLY]: "892bb907b4131a295ff660f5779a256538862ab3",
  [BOOT("auth")]: "2ccf6b4ad4b2c120129375254b2a7fc15f24e734", [BOOT("auth_custom")]: "acaf4f295ad274654010dc5f486bc9174220bc1a",
  [BOOT("models")]: "02e7f9e8a705e4fda77b09a1e97c7a92f0349697", [BOOT("network_ready")]: "f5ca14bdaf931c27c7aa2901408cd2cc78722629",
  [BOOT("volumes")]: "7b34ecd88ffa09e6d568f800dcf4f5765d4ed78a", [CONFIG_BOUNDS]: "71e20bdd8fb3a39b5f0e896a5eda89f0a1d40074",
  [TOPOLOGY]: "c88ab287a7e99614c66fc28a7877cafe825fa4e2", [SECRET_HANDOFF]: "04d26bef46871c9a6ee006d38b8eee0e9f14cb50",
  [PROMETHEUS]: "543f1530686b6f0d74ec604d7f499b41c5635677",
};

/** Static review of tinfoilsh/cvmimage at platform-v0.1.0 and platform-v0.1.15. */
export const CONFINEMENT_REVIEW: ConfinementReview = Object.freeze<ConfinementReview>({
  revisions: [
    { commit: "57c02daf868f5f95692c42e0cfe557df2b61b5f0", blobs: { ...shared,
      [KERNEL]: "18ce5a4e0b21a2a6c843d82e3c2fddf3e54a2ad9", [PID1]: "5e8ecdeee94f1ddb17c3aaa49e98b5b8dcc14246",
      [SHIM_API]: "eb78f2c9788b4579ce257332b9b4dbd00cd95b90", [SHIM_MAIN]: "a2e047104ddf3d7328c87c91ce86a0cb302129b0",
      [GOMOD]: "c3c69572063e91876ba3addd29a19c09db10f7bc", [COLLATERAL_CLIENT]: "0b39573a7c7be1d6ec102dd38b95afac8499279f",
      [COLLATERAL_REQUEST]: null, [KEY]: "2f0f2251edd6c0130232f9adeaed0678843b2497", [ONLINE]: "649076c6011b8d5317195a2a3353432f3a513e6b",
      [BOOT("keyserver")]: "ac3cd05dfe7eb81d343611b245c59a31ef5d07e3", [BOOT("main")]: "ffaf80f3ec945017535c94d23936ecdaf14f5819",
      [BOOT("secrets")]: "9b5d91fb4eac3f9f7d2be265380dc548abcfb13c", [ATTESTATION_SOCKET]: "38613f7c5f74918ede55021ec58f067e271e0312",
      [BOOT("cpuattest")]: "70c397469b6250b67997bd7bc49c7ac5076f4842", [COLLATERALS]: "276e3b25439455049a08b38d0e0f0009264e49a5" } },
    { commit: "ba6affd593d6ef561b4cdf4765f7acf0f70247b0", blobs: { ...shared,
      [KERNEL]: "f2effca1ff51979b75674567619640dac8c7a2da", [PID1]: "72d8a3cf0073304ec78505494973c07fb0a90b39",
      [SHIM_API]: "f011936a913d8e512e232b40e731fabd5db1b64e", [SHIM_MAIN]: "df57c60f44dbaa279d44dd02d3e6c4a8a0ad9b73",
      [GOMOD]: "015d8af96245a29e5d044f1e0b3904360eaaf13a", [COLLATERAL_CLIENT]: "8ae3db1cf5124b1833a840e11935bddc2a04d230",
      [COLLATERAL_REQUEST]: "00fca350ba2d586ac9ccb79da4706383dc185795", [KEY]: "2eb921c52446215b6f1e957cf2ca18f6f475e962", [ONLINE]: "7c75cc29eaafa5c954b56156604d284884175702",
      [BOOT("keyserver")]: "2fb0cdbe6b8777ff51bada635cbda447d982255a", [BOOT("main")]: "368fe13822722ca71f11e38daeaa35d9d8d774fc",
      [BOOT("secrets")]: "25da67b640c4432f2425747dd62f2e22d09bbc63", [ATTESTATION_SOCKET]: "21ca6864c5e2285d9ca93fc5b5ede74fdc5183aa",
      [BOOT("cpuattest")]: "3ac0a729366706424d8c077222aff8824ede97f6", [COLLATERALS]: "c6095be9f2abd75ad9ecd7b92d981214d3759c37" } },
  ],
  criteria: [
    { id: "C1", paths: [NFT, INBOUND, PID1, SHIM_API, TUNNEL, BEARER, METRICS, PROMETHEUS, CONFIG, CONTAINERS_MAIN, FABRIC], status: "partial",
      detail: "only TCP 443 reaches the guest, with no shell, SSH, debug API or console, but the metrics endpoints are gated by an unmeasured operator key" },
    { id: "C2", paths: [NFT, DAEMON, CONTAINERS_MAIN, CONTAINERS, CONTAINERS_FIREWALL_SETUP, CONTAINER_FIREWALL, NFT_APPLY, CONTAINER_NET], status: "meets",
      detail: "the engine container has its own network namespace on a closed bridge to the shim, all capabilities dropped, a read-only root and no-new-privileges" },
    { id: "C3", paths: [NFT, RESOLV, PID1, HARDENING, EGRESS, EGRESS_MAIN], status: "fails",
      detail: "the guest firewall's output policy accepts every destination, and the shim and root daemons share the host network namespace" },
    { id: "C4", paths: [PID1, SHIM_MAIN, SHIM_API, UPSTREAM], status: "fails",
      detail: "one shim process terminates TLS, holds the HPKE key, decrypts bodies and reaches the network" },
    { id: "C5", paths: [SHIM_MAIN, SHIM_API, COLLATERALS, KEY, ONLINE, COLLATERAL_CLIENT, COLLATERAL_REQUEST, GOMOD], status: "partial",
      detail: "authorization metadata has a fixed schema and measured default destinations, but the process that sends it also holds body plaintext" },
    { id: "C6", paths: [PID1, SETUP, HARDENING, FILESYSTEMS, CERT, IDENTITY, PATHS, PASSWD], status: "fails",
      detail: "both serving private keys are readable by every root-UID service" },
    { id: "C7", paths: [PID1, HARDENING, SECCOMP, KERNEL, DAEMON], status: "partial",
      detail: "the shim's sockets are limited to IPv4 and IPv6, but the root daemons' are not and the kernel includes virtio-vsock" },
    { id: "C8", paths: EXTERNAL_CONFIG, status: "meets",
      detail: `under pi-tee's ${CONFINEMENT_PROFILE} runtime profile, unmeasured operator input cannot widen C2–C7; only the metrics key touches C1` },
    { id: "C9", paths: [PID1, HARDENING, CONTAINERS_MAIN, CONTAINERS], status: "fails",
      detail: "a network-capable service keeps Docker API access, which allows exec into the engine" },
  ],
});

const pathsOf = (review: ConfinementReview) => [...new Set(review.criteria.flatMap(c => c.paths))];

/** Reviewed status for each criterion whose files all equal one reviewed revision; unknown otherwise. */
export function assessGuestConfinement(source: { blobs?: ReadonlyMap<string, string | null>; profile?: unknown }, review: ConfinementReview = CONFINEMENT_REVIEW): IsolationCriterion[] {
  return review.criteria.map(({ id, paths, status, detail }) => {
    if (source.profile !== CONFINEMENT_PROFILE) return { id, status: "unknown", detail: `reviewed only under the ${CONFINEMENT_PROFILE} runtime profile` };
    const blobs = source.blobs;
    if (!blobs) return { id, status: "unknown", detail: "the guest's cvmimage source tree could not be authenticated, so the reviewed files cannot be compared" };
    const lookup = (path: string) => blobs.has(path) ? blobs.get(path)! : undefined;
    const match = review.revisions.find(revision => paths.every(path => lookup(path) !== undefined && lookup(path) === revision.blobs[path]));
    if (match) return { id, status, detail: `${detail} (source matches the review of cvmimage ${match.commit.slice(0, 7)})` };
    const changed = paths.filter(path => !review.revisions.some(revision => lookup(path) !== undefined && lookup(path) === revision.blobs[path]));
    const what = changed.length ? `changed since review: ${changed.join(", ")}` : "files match different reviewed revisions, a combination that was not reviewed";
    return { id, status: "unknown", detail: `${status === "meets" ? "possible regression; " : ""}${what}; reviewed as ${status}` };
  });
}

const REPO_API = "https://api.github.com/repos/tinfoilsh/cvmimage/git";
const HEX40 = /^[a-f0-9]{40}$/;
const rejected = () => new TeeError("TEE_GUEST_SOURCE_REJECTED");

/** Runs one check in a worker, bounded in memory and time, off the dispatch event loop. */
function verifyOffThread(task: { kind: "commit"; commit: string; bytes: Buffer }, signal: AbortSignal): Promise<string>;
function verifyOffThread(task: { kind: "tree"; tree: string; bytes: Buffer; paths: readonly string[] }, signal: AbortSignal): Promise<Map<string, string | null>>;
function verifyOffThread(task: { kind: string; bytes: Buffer } & Record<string, unknown>, signal: AbortSignal): Promise<unknown> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    // Source runs (tests) use the built worker, as Privatemode's transport does.
    const worker = new Worker(new URL(import.meta.url.endsWith(".ts") ? "../dist/guest-source-worker.js" : "./guest-source-worker.js", import.meta.url), {
      workerData: { ...task, bytes: new Uint8Array(task.bytes) }, resourceLimits: { maxOldGenerationSizeMb: 64 },
    });
    let settled = false;
    const finish = (error?: unknown, value?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      void worker.terminate();
      if (error) reject(error); else resolve(value);
    };
    const abort = () => finish(signal.reason ?? rejected());
    const timer = setTimeout(() => finish(rejected()), 10000);
    signal.addEventListener("abort", abort, { once: true });
    worker.once("message", (message: { tree?: string; blobs?: [string, string | null][]; error?: true }) => {
      if (message.error) finish(rejected());
      else finish(undefined, task.kind === "commit" ? message.tree : new Map(message.blobs));
    });
    worker.once("error", () => finish(rejected()));
    worker.once("exit", () => finish(rejected()));
  });
}

/**
 * Fetches and authenticates the pinned files' blob ids for an authenticated
 * cvmimage commit: two immutable GitHub API lookups, persisted once verified
 * alongside the build chain's GitHub metadata.
 */
export async function loadGuestSource(options: { commit: string; signal: AbortSignal; fetch?: typeof globalThis.fetch; persistentCacheDir?: string; paths?: readonly string[] }): Promise<Map<string, string | null>> {
  const { commit, signal } = options;
  const fetch = options.fetch ?? globalThis.fetch;
  const paths = options.paths ?? pathsOf(CONFINEMENT_REVIEW);
  if (!HEX40.test(commit)) throw rejected();
  const dir = options.persistentCacheDir ?? (options.fetch ? undefined : defaultPersistentCacheDir());
  const location = (url: string) => dir && join(dir, createHash("sha256").update(url).digest("hex"));
  // Persisted bytes are rechecked on every read; a failing entry is removed and fetched again.
  async function lookup<T>(url: string, maxBytes: number, check: (bytes: Buffer) => Promise<T>): Promise<{ value: T; bytes: Buffer }> {
    const path = location(url);
    if (path && await privateDirectory(dir!)) {
      const stored = await readFile(path).catch(() => undefined);
      if (stored && stored.length <= maxBytes) {
        try { return { value: await check(stored), bytes: stored }; }
        catch { signal.throwIfAborted(); await rm(path, { force: true }).catch(() => {}); }
      }
    }
    signal.throwIfAborted();
    const response = await fetch(url, { signal, redirect: "error", headers: { accept: "application/vnd.github+json" } });
    if (!response.ok || !response.body) { await response.body?.cancel(); throw new TeeError("TEE_GUEST_SOURCE_UNAVAILABLE"); }
    const bytes = Buffer.from(await readBoundedBody(response.body, maxBytes, signal));
    return { value: await check(bytes), bytes };
  }
  const commitUrl = `${REPO_API}/commits/${commit}`;
  const commitLookup = await lookup(commitUrl, MAX_COMMIT_BYTES, bytes => verifyOffThread({ kind: "commit", commit, bytes }, signal));
  const treeUrl = `${REPO_API}/trees/${commitLookup.value}?recursive=1`;
  const treeLookup = await lookup(treeUrl, MAX_TREE_BYTES, bytes => verifyOffThread({ kind: "tree", tree: commitLookup.value, bytes, paths }, signal));
  if (dir) await persistMetadata(dir, new Map([[location(commitUrl)!, commitLookup.bytes], [location(treeUrl)!, treeLookup.bytes]]));
  return treeLookup.value;
}

type SourceEntry = { value?: Map<string, string | null>; pending?: boolean; retryAt?: number };
const sources = new WeakMap<object, Map<string, SourceEntry>>();

/**
 * Verified blob ids for `commit` if this process already has them; never
 * waits. Otherwise starts one background lookup per commit, bounded by its
 * own timeout and retried at most once a minute after a failure, so a later
 * request can report the criteria.
 */
export function guestSourceNow(options: { commit: string; fetch?: typeof globalThis.fetch; load?: typeof loadGuestSource; timeoutMs?: number }): Map<string, string | null> | undefined {
  const load = options.load ?? loadGuestSource;
  const owner: object = options.load ?? options.fetch ?? globalThis.fetch;
  let byCommit = sources.get(owner);
  if (!byCommit) { byCommit = new Map(); sources.set(owner, byCommit); }
  const entry = byCommit.get(options.commit) ?? {};
  if (entry.value) return new Map(entry.value);
  if (entry.pending || (entry.retryAt !== undefined && Date.now() < entry.retryAt)) return undefined;
  if (!byCommit.has(options.commit) && byCommit.size >= 16) byCommit.delete(byCommit.keys().next().value!);
  byCommit.set(options.commit, entry);
  entry.pending = true;
  Promise.resolve().then(() => load({ commit: options.commit, signal: AbortSignal.timeout(options.timeoutMs ?? 30000), fetch: options.fetch })).then(
    value => { entry.value = value; entry.pending = false; },
    () => { entry.pending = false; entry.retryAt = Date.now() + 60000; });
  return undefined;
}
