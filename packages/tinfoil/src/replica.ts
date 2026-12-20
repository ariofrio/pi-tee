import { randomBytes } from "node:crypto";
import { recordFailure, fetchUpstream, readBoundedBody, TeeError, withAbort } from "pi-tee-core";
import type { appraiseWorker } from "./worker-appraisal.js";
import { v3Model } from "./worker-profile.js";

export const MAX_REPLICA_PICKS = 8;
export const REPLICA_PICK_MS = 120000;
export const REPLICA_ENDPOINT = "https://inference-gateway.tinfoil.sh/replica-attestation";
export const REPLICA_SEAL = /^(?![0-9]+$|0x[0-9a-f]*$|localhost$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export type Replica = Readonly<{ seal: string; model: string }>;
type Evidence = { model: string; signal: AbortSignal; raw: string; nonce: string; challengeAt: number; checkTime: () => void };

// Only a normal CPU-policy verdict or authenticated G2 is worker-local.
// Bad envelopes and G3 can also represent systemic failures.
export class ReplicaPolicyRejection extends TeeError {
  constructor(code: "TEE_CPU_POLICY_REJECTED" | "TEE_GPU_POLICY_REJECTED") { super(code); }
}

// One request-local sequence. Only an appraised key authorizes encryption;
// neither a catalog address nor the gateway's opaque label is a key source.
export function replicaPicker(model: string, verify: (evidence: Evidence) => ReturnType<typeof appraiseWorker>,
  fetch = globalThis.fetch) {
  if (!v3Model(model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
  const excluded: string[] = [];
  let stopped = false;
  return async (parent: AbortSignal, selectionDeadline = Infinity) => {
    if (stopped || excluded.length >= MAX_REPLICA_PICKS) return;
    stopped = true;
    const deadline = Math.min(performance.now() + REPLICA_PICK_MS, selectionDeadline);
    const signal = AbortSignal.any([parent, AbortSignal.timeout(REPLICA_PICK_MS)]);
    // Timers cannot run during a synchronous stall or a chain of microtasks.
    function checkTime() {
      signal.throwIfAborted();
      if (performance.now() >= deadline)
        throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
    }
    const challengeAt = Date.now();
    const nonce = randomBytes(32).toString("hex");
    const url = REPLICA_ENDPOINT + "?nonce=" + nonce + (excluded.length ? "&exclude=" + excluded.join(",") : "");
    let seal: string | null, raw: string;
    try {
      checkTime();
      const response = await withAbort(fetchUpstream(fetch, url, { method: "GET", signal, redirect: "error",
        credentials: "omit", headers: { "X-Tinfoil-Model": model } }, "evidence", "TEE_WORKER_DISCOVERY_UNAVAILABLE"), signal);
      try { checkTime(); }
      catch (error) { void response.body?.cancel().catch(() => {}); throw error; }
      const h = response.headers;
      seal = h.get("x-tinfoil-seal");
      // Fetch joins repeated custom headers with a comma, which neither
      // the exact project/model nor a single DNS label can contain.
      if (response.status !== 200 || response.redirected || (response.url && response.url !== url) ||
          !seal || !REPLICA_SEAL.test(seal) || excluded.includes(seal) ||
          h.get("x-tinfoil-project") !== "tinfoil-inference/" + model || h.get("x-tinfoil-repo") ||
          (h.has("x-tinfoil-model") && h.get("x-tinfoil-model") !== model)) {
        void response.body?.cancel().catch(() => {});
        throw new TeeError("TEE_WORKER_DISCOVERY_UNAVAILABLE");
      }
      raw = new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, 2 << 20, signal));
      checkTime();
      const doc = JSON.parse(raw);
      if (doc?.format !== "https://tinfoil.sh/predicate/attestation/v3" || doc.challenge?.nonce !== nonce ||
          doc.collateral_format !== "https://tinfoil.sh/predicate/attestation-collaterals/v3") throw new TeeError("TEE_ENVELOPE_REJECTED");
    } catch (error) {
      checkTime();
      throw error instanceof TeeError ? error : new TeeError("TEE_ENVELOPE_REJECTED");
    }
    // Only a valid, distinct pick permits another attempt. Never repeat a
    // failed discovery, or fall back to the catalog after a replica failure.
    excluded.push(seal);
    checkTime();
    let keys;
    try {
      keys = await withAbort(verify({ model, raw, signal, nonce, challengeAt, checkTime }), signal);
    } catch (error) {
      checkTime();
      if (error instanceof ReplicaPolicyRejection) stopped = false;
      if (error instanceof TeeError && error.code === "TEE_CPU_POLICY_REJECTED" && !error.upstream && !error.cause) {
        stopped = false;
        throw recordFailure(new ReplicaPolicyRejection("TEE_CPU_POLICY_REJECTED"), "cpuPolicy", true);
      }
      throw error;
    }
    checkTime();
    if (keys.security.workerGeneration !== "v3") throw new TeeError("TEE_ENVELOPE_REJECTED");
    stopped = false;
    return { replica: Object.freeze({ seal, model }), keys };
  };
}
