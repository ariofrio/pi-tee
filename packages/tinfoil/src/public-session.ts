import { randomInt } from "node:crypto";
import { connect as netConnect } from "node:net";
import { bindAssessment, assessRoute, compareRoutes, EligibilityFailure, optimalCandidate, parsePolicy, withAbort, RouteRejection, TeeError, type SecurityPolicy, type PublicBuildProfile, type PublicRouteCandidate, type SdkTransport } from "pi-tee-core";
import { REPLICA_PICK_MS, ReplicaPolicyRejection, type Replica, type replicaPicker } from "./replica.js";
import { openEncryptedWorkerTransport } from "./direct.js";
import { PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST, PUBLIC_BUILD_PROFILE_ID } from "./public-policy.js";
import { appraiseWorker } from "./worker-appraisal.js";
import { classicRepo, WORKER_CHECKS, WORKER_MODELS } from "./worker-profile.js";
import { discoverTinfoilWorkers } from "./worker-discovery.js";

// Requests address this canonical endpoint; the transport dials only the
// worker whose evidence was just appraised. `.invalid` never resolves.
export const PUBLIC_BUILD_BASE_URL = "https://direct-worker.tinfoil.invalid/v1";
const MAX_WORKER_ATTEMPTS = 8;
// Untrusted ordering hint only: the last host that passed is tried first.
const lastHealthy = new Map<string, string>();
// Classic appraisal=reuse only: a later request under the same route, model and policy
// may reuse an accepted appraisal until shortly before its admission expiry.
// Reuse never extends that expiry. An appraisal becomes reusable only after its
// dispatch reads a response body to a clean end with every frame authenticated,
// and is unavailable while a dispatch using it is unfinished; any other outcome
// drops it.
const REUSE_MARGIN_MS = 5000;
type Worker = { keys: WorkerKeys } & ({ host: string; replica?: never } | { replica: Replica; host?: never });
const reusable = new Map<string, Worker>();

function isPublicModel(model: string) { return WORKER_MODELS.includes(model); }

type WorkerKeys = Awaited<ReturnType<typeof appraiseWorker>>;
export type WorkerSelection = {
  dispatch: boolean;
  requiredGeneration?: "classic" | "v3";
  budget?: { signal: AbortSignal; deadline: number; callerDeadline?: number };
};

type SelectionDeps = WorkerSelection & {
  discover: (model: string, signal: AbortSignal) => Promise<string[] | ReturnType<typeof replicaPicker>>;
  reachable: (hosts: string[], signal: AbortSignal) => Promise<string[]>;
  appraise: (model: string, host: string, signal: AbortSignal) => Promise<WorkerKeys>;
};

// TCP reachability only: many advertised workers accept no direct
// connections. It authorizes nothing; it keeps them from using up appraisals.
// At most 16 attempts run at once, and probing stops after eight reachable
// hosts, matching the appraisal budget.
// Delivery order decides which hosts finish probing first; reachability is only
// an availability hint. The caller takes a bounded slice and appraises it afresh.
function reachableHosts(hosts: string[], signal: AbortSignal): Promise<string[]> {
  return new Promise(resolve => {
    const reachable: string[] = [];
    let next = 0, running = 0, finished = false;
    const done = () => { if (!finished) { finished = true; resolve(reachable); } };
    const launch = () => {
      while (!finished && running < 16 && next < hosts.length && reachable.length < 8 && !signal.aborted) {
        const host = hosts[next++]!;
        running++;
        probe(host, signal).then(ok => {
          running--;
          if (ok) reachable.push(host);
          if (reachable.length >= 8 || signal.aborted || (next >= hosts.length && running === 0)) done();
          else launch();
        });
      }
      if (running === 0) done();
    };
    launch();
  });
}

function probe(host: string, signal: AbortSignal): Promise<boolean> {
  return new Promise(done => {
    const socket = netConnect({ host, port: 443 });
    const finish = (ok: boolean) => { clearTimeout(timer); signal.removeEventListener("abort", abort); socket.destroy(); done(ok); };
    const abort = () => finish(false);
    const timer = setTimeout(() => finish(false), 3000);
    signal.addEventListener("abort", abort, { once: true });
    socket.once("connect", () => finish(true)).once("error", () => finish(false));
  });
}

/** `scope` names the route; without it, every call appraises afresh. */
export async function selectPublicWorker(model: string, parent: AbortSignal, deps: Partial<SelectionDeps> = {}, policy: SecurityPolicy = parsePolicy(), scope?: string) {
  const [worker] = await collectPublicWorkers(model, parent, deps, policy, scope);
  if (!worker?.host) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
  return { host: worker.host, keys: worker.keys, settle: worker.claim() };
}

export async function collectPublicWorkers(model: string, parent: AbortSignal, deps: Partial<SelectionDeps>, policy: SecurityPolicy, scope?: string) {
  const { budget, requiredGeneration } = deps;
  const checkGeneration = ({ keys, replica }: Worker) => {
    const generation = keys.security.workerGeneration;
    if ((requiredGeneration !== undefined && generation !== requiredGeneration) ||
        (replica ? scope !== "tinfoil-gateway" || keys.security.route !== scope || replica.model !== model || generation !== "v3"
          : generation === "v3"))
      throw new TeeError("TEE_ENVELOPE_REJECTED");
  };
  const signal = budget ? AbortSignal.any([parent, budget.signal]) : parent;
  const callerExpired = () => budget?.callerDeadline !== undefined && performance.now() >= budget.callerDeadline;
  const checkCaller = () => {
    parent.throwIfAborted();
    if (callerExpired()) throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
  };
  const outOfTime = () => budget && (budget.signal.aborted || performance.now() >= budget.deadline);
  const checkSelection = () => {
    checkCaller();
    if (outOfTime()) throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
  };
  checkSelection();
  const reuseKey = scope !== undefined && policy.appraisal === "reuse" && requiredGeneration !== "v3" &&
    classicRepo(model, scope === "tinfoil-gateway") ? JSON.stringify([scope, model, { ...policy, warnings: undefined }]) : undefined;
  // Looking at a cached worker must not consume it. Claim atomically only
  // after the final comparison; never reuse a lease from a later generation.
  const offer = (entry: Worker, keys = entry.keys, cached = false) => {
    let claimed = false;
    const available = () => !claimed && !parent.aborted && !callerExpired() && Date.now() < keys.publicBuild.expiresAt - (cached ? REUSE_MARGIN_MS : 0)
      && (!cached || reusable.get(reuseKey!) === entry);
    return { ...entry, keys, leaseIdentity: entry.keys, available, claim() {
      parent.throwIfAborted();
      if (!available()) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
      claimed = true;
      if (cached) reusable.delete(reuseKey!);
      if (entry.host) lastHealthy.set(model, entry.host);
      let settled = false;
      return (complete: boolean) => {
        if (settled) return;
        settled = true;
        if (complete && reuseKey !== undefined && !entry.replica) reusable.set(reuseKey, { ...entry });
      };
    } };
  };
  for (const [key, entry] of reusable) if (Date.now() >= entry.keys.publicBuild.expiresAt - REUSE_MARGIN_MS) reusable.delete(key);
  const stored = reuseKey === undefined ? undefined : reusable.get(reuseKey);
  if (stored && !stored.replica) {
    checkSelection();
    checkGeneration(stored);
    const checkedAt = new Date(stored.keys.publicBuild.checkedAt).toISOString();
    const keys = { ...stored.keys, security: { ...stored.keys.security, observed: [...stored.keys.security.observed,
      `Reused the appraisal checked at ${checkedAt} (appraisal=reuse): this request sent no fresh challenge and rechecked no CPU, GPU, revocation, key or freshness evidence.`] } };
    return [offer(stored, keys, true)];
  }
  let claimedTag: string | undefined, expectedV3: boolean | undefined;
  const discover = deps.discover ?? (async (model: string, signal: AbortSignal) => {
    const repository = classicRepo(model);
    if (!repository || requiredGeneration === "v3") throw new EligibilityFailure("route");
    const workers = await discoverTinfoilWorkers({ model, repository, signal });
    claimedTag = workers[0]?.claimedTag;
    expectedV3 = workers[0]?.project !== undefined;
    if (expectedV3) throw new EligibilityFailure("route");
    return workers.map(candidate => candidate.host);
  });
  const reachable = deps.reachable ?? reachableHosts;
  const appraise = deps.appraise ?? ((model: string, host: string, signal: AbortSignal) => appraiseWorker({ model, host, claimedTag, expectedV3, signal: AbortSignal.any([signal, AbortSignal.timeout(120000)]), policy }));
  checkSelection();
  const source = await discover(model, signal);
  checkSelection();
  // A gateway picker must never enter the DNS probing or host ordering path.
  if (typeof source === "function" && scope !== "tinfoil-gateway") throw new TeeError("TEE_ENVELOPE_REJECTED");
  const candidates = typeof source === "function" ? [] : await reachable(source, signal);
  checkSelection();
  for (let index = candidates.length - 1; index > 0; index--) {
    const other = randomInt(index + 1);
    [candidates[index], candidates[other]] = [candidates[other]!, candidates[index]!];
  }
  const preferred = lastHealthy.get(model);
  if (preferred && candidates.includes(preferred)) candidates.unshift(...candidates.splice(candidates.indexOf(preferred), 1));
  // Each candidate gets a fresh challenge and full appraisal; discovery and
  // reachability never authorize one, and a failure relaxes nothing for the next.
  let rejection: TeeError | undefined;
  let unavailable: TeeError | undefined;
  let terminal: TeeError | undefined;
  // At most eight. Keep runners-up: a stronger worker can expire while
  // another is being appraised, even when both qualified at the time.
  const qualified: Worker[] = [];
  let bestRejected: WorkerKeys["security"] | undefined;
  for (let i = 0; i < MAX_WORKER_ATTEMPTS; i++) {
    const host = candidates[i];
    checkCaller();
    if (outOfTime()) break;
    // Include the async handoff back to this loop in the pick's cap.
    const cutoff = typeof source === "function"
      ? Math.min(performance.now() + REPLICA_PICK_MS, budget?.deadline ?? Infinity, budget?.callerDeadline ?? Infinity)
      : Infinity;
    try {
      const worker: Worker | undefined = typeof source === "function"
        ? await withAbort(source(signal, cutoff), signal)
        : host ? { host, keys: await withAbort(appraise(model, host, signal), signal) } : undefined;
      checkCaller();
      if (!worker || outOfTime() || performance.now() >= cutoff) break;
      checkGeneration(worker);
      const { keys } = worker;
      if (!assessRoute(policy, keys.security).accepted) {
        if (!bestRejected || compareRoutes(keys.security, bestRejected) < 0) bestRejected = keys.security;
        if (!worker.replica) throw new RouteRejection(keys.security);
        // Only seek a stronger replica for authenticated H2/G2 shortfalls.
        // G3 can mask verifier or collateral failures.
        const { host, gpu } = keys.security;
        if ((host !== 1 && host !== 2) || (gpu !== 1 && gpu !== 2) ||
            !assessRoute(policy, { ...keys.security, host: 1, gpu: 1 }).accepted) break;
        continue;
      }
      if (!Number.isSafeInteger(keys.publicBuild.expiresAt) || keys.publicBuild.expiresAt <= Date.now()) {
        throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
      }
      if (outOfTime() || performance.now() >= cutoff) break;
      qualified.push(worker);
      // G3 is the best possible reported GPU level when appraisal is unchecked.
      if (optimalCandidate(WORKER_CHECKS, policy, keys.security)) break;
    } catch (error) {
      checkCaller();
      if (outOfTime() || performance.now() >= cutoff) break;
      if (typeof source === "function" && !(error instanceof ReplicaPolicyRejection)) {
        terminal = error instanceof TeeError ? error : new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
        break;
      }
      if (host && lastHealthy.get(model) === host) lastHealthy.delete(model);
      // Report a verification failure in preference to unreachable workers.
      if (error instanceof TeeError && error.code !== "TEE_ATTESTATION_REJECTED" && error.code !== "TEE_PUBLIC_ARTIFACT_UNAVAILABLE") rejection ??= error;
      else if (error instanceof TeeError && error.code === "TEE_PUBLIC_ARTIFACT_UNAVAILABLE") unavailable = error;
    }
  }
  checkCaller();
  const now = Date.now();
  const valid = qualified.filter(candidate => candidate.keys.publicBuild.expiresAt > now)
    .sort((a, b) => compareRoutes(a.keys.security, b.keys.security));
  if (valid.length) return valid.map(entry => offer(entry));
  if (terminal) throw terminal;
  if (qualified.length) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
  throw (bestRejected && new RouteRejection(bestRejected)) ?? rejection ?? unavailable ?? new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
}

/** Each request gets its own transport. Its appraisal settles complete only
 * once the response body is read to a clean end, every frame having
 * authenticated. A failed or rejected dispatch, a body error or cancel, an
 * abort of `signal` or of the request, and disposal settle it incomplete,
 * independently of reads. */
export function reuseAfterCompleteResponse(signal: AbortSignal, transport: SdkTransport, settle: (complete: boolean) => void): SdkTransport {
  let done = false;
  const finish = (complete: boolean) => {
    if (done) return;
    done = true;
    signal.removeEventListener("abort", drop);
    settle(complete);
  };
  const drop = () => finish(false);
  if (signal.aborted) drop(); else signal.addEventListener("abort", drop, { once: true });
  return { ...transport,
    dispose: () => { drop(); transport.dispose?.(); },
    fetch: async (input, init) => {
      const requestSignal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
      if (requestSignal?.aborted) drop(); else requestSignal?.addEventListener("abort", drop, { once: true });
      let response: Response;
      try { response = await transport.fetch(input, init); } catch (error) { drop(); throw error; }
      if (!response.ok || !response.body) { drop(); return response; }
      const reader = response.body.getReader();
      const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
          let next: ReadableStreamReadResult<Uint8Array>;
          try { next = await reader.read(); } catch (error) { drop(); controller.error(error); return; }
          if (!next.done) { controller.enqueue(next.value); return; }
          finish(true);
          controller.close();
        },
        cancel(reason) { drop(); return reader.cancel(reason); },
      });
      return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
    } };
}

export function deferWorker(signal: AbortSignal, worker: Awaited<ReturnType<typeof collectPublicWorkers>>[number],
  security: PublicRouteCandidate["security"], model: string, profile: string, authorityPolicyDigest: string,
  open: () => Promise<SdkTransport>): PublicRouteCandidate {
  const { platform: _platform, gpus: _gpus, ...admission } = worker.keys.publicBuild;
  return bindAssessment<PublicRouteCandidate>({
    security, admission: { profile, model, authorityPolicyDigest, ...admission },
    available: worker.available,
    async openTransport() {
      const settle = worker.claim();
      try { return reuseAfterCompleteResponse(signal, await open(), settle); }
      catch (error) { settle(false); throw error; }
    },
  }, worker.leaseIdentity);
}

export async function openBestWorker(candidates: readonly PublicRouteCandidate[]) {
  const best = candidates.find(candidate => candidate.available());
  if (!best) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
  return bindAssessment({ security: best.security, admission: best.admission, transport: await best.openTransport() });
}

export async function appraiseDirectCandidates(signal: AbortSignal, model: string, policy: SecurityPolicy, selection: WorkerSelection = { dispatch: false }) {
  if (!isPublicModel(model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
  const workers = await collectPublicWorkers(model, signal, selection, policy, "tinfoil-direct");
  return workers.map(worker => {
    if (!worker.host) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
    return deferWorker(signal, worker, worker.keys.security, model, PUBLIC_BUILD_PROFILE_ID, PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST,
      () => openEncryptedWorkerTransport(signal, worker.host, worker.keys, worker.keys.publicBuild.expiresAt, PUBLIC_BUILD_BASE_URL));
  });
}

export async function openRatedPublicWorkerTransport(...args: Parameters<typeof appraiseDirectCandidates>) {
  return openBestWorker(await appraiseDirectCandidates(...args));
}

/** SDK-policy route over the same appraisal. */
export async function openPublicWorkerTransport(signal: AbortSignal, model: string): Promise<SdkTransport> {
  if (!isPublicModel(model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
  const { host, keys } = await selectPublicWorker(model, signal);
  return openEncryptedWorkerTransport(signal, host, keys, keys.publicBuild.expiresAt, PUBLIC_BUILD_BASE_URL);
}

export const PUBLIC_BUILD_PROFILE: PublicBuildProfile = Object.freeze({
  id: PUBLIC_BUILD_PROFILE_ID,
  assumptions: Object.freeze([
    "Local OS, clock, Pi/runtime, enabled extensions/hooks/tools, locked dependencies and the hash-checked WebAssembly CPU-helper/NVIDIA verifier modules are trusted.",
    "Intel TDX and AMD SEV-SNP manufacturer roots, hardware/firmware, signed collateral and revocation authenticate fresh CPU-bound device bytes and endpoint keys. Only production machine policies are accepted. TDX requires UpToDate appraisal and local floors; SEV-SNP requires firmware and microcode with the fixes from AMD-SB-3019, 3020, 3027, 3059 and 3061 for the reported CPU, AMD's CRL, a non-debug, non-migratable VMPL0 guest and the pinned tinfoilsh/edk2 OVMF in the recomputed launch digest.",
    "NVIDIA device/reference roots, fresh OCSP, signed golden references and the authenticated protected mode (SPT for one GPU, Blackwell MPT for several) are trusted with the manufacturer's protected-transfer/reset contract; local version floors constrain upgrades.",
    "V3 requires a complete released model config and separately authenticated guest, engine, platform and freshness receipts. V3 is not available on this direct route.",
    "Those accepted publishers are trusted for correct measurements, safe dependency selection, private per-boot keys, immutable runtime/model inputs, closed engine egress and preserved GPU-channel/reset behavior. The engine image runs vLLM, optionally behind Tinfoil's inference-sidecar proxy, which also sees plaintext.",
    "OCI build/source claims inherit the workload publisher's release endorsement. Independent rebuilds and per-release source review are outside this policy.",
    "Tinfoil receives API credentials and host/path/domain metadata for authorization/billing, controls availability and chooses which advertised worker is reachable. The serving contract declares all plaintext/key-capable guest processes and constrained operator inputs.",
    "The owned TLS/EHBP transport binds keys before credentials/body, sends once and uses a fresh encrypted cache salt. This contract covers its dispatches; whole-Pi-session protection remains unestablished.",
  ]),
  authorityPolicyDigest: PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST,
  modelIds: WORKER_MODELS,
  baseUrl: PUBLIC_BUILD_BASE_URL,
  async openSession({ signal, model }: Parameters<PublicBuildProfile["openSession"]>[0]) {
    if (!isPublicModel(model.id)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
    const { host, keys } = await selectPublicWorker(model.id, signal);
    signal.throwIfAborted();
    const { platform: _platform, gpus: _gpus, ...admission } = keys.publicBuild;
    return {
      admission: { profile: PUBLIC_BUILD_PROFILE_ID, model: model.id, authorityPolicyDigest: PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST, ...admission },
      transport: await openEncryptedWorkerTransport(signal, host, keys, keys.publicBuild.expiresAt, PUBLIC_BUILD_BASE_URL),
    };
  },
});
