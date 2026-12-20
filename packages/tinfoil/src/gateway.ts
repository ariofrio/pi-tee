import { createHash } from "node:crypto";
import { markCheckedOnly, withAbort, fetchUpstream, readBoundedBody, record, RouteRejection, TeeError, type SecurityPolicy } from "pi-tee-core";
import { classicRepo, workerProject, requireV3Gateway, WORKER_MODELS } from "./worker-profile.js";
import { openEncryptedGatewayTransport, TINFOIL_GATEWAY_BASE_URL } from "./direct.js";
import { MAX_REPLICA_PICKS, REPLICA_ENDPOINT, REPLICA_SEAL } from "./replica.js";
import { appraiseWorker, gatewayReplicas, WORKER_HOST } from "./worker-appraisal.js";
import { collectPublicWorkers, deferWorker, openBestWorker, type WorkerSelection } from "./public-session.js";
import { PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST, PUBLIC_BUILD_PROFILE_ID } from "./public-policy.js";

export const GATEWAY_LIMITATIONS = [
  "V3 selection discloses the model and previous opaque replica labels to the gateway without caller credentials or cache hints. Anonymous selection cannot guarantee caller eligibility.",
  "Gateway EHBP authenticates individual frames, but has no authenticated end-of-stream marker: the gateway can truncate at a frame boundary. Pi's SSE finish_reason check detects an unfinished completion; trailing usage can still disappear.",
  "Gateway EHBP has no anti-replay: the gateway can replay a sealed request to the same worker, causing duplicate inference and billing, and return an equally authentic duplicate response. Client send-once does not prevent gateway replay.",
];

// Seal headers route ciphertext; the appraised worker key authenticates it.
// Include the extra metadata recipient and frame/replay limits in admission identity.
const gatewayAuthorityDigest = createHash("sha256").update(JSON.stringify({
  workerAppraisal: PUBLIC_BUILD_AUTHORITY_POLICY_DIGEST, models: WORKER_MODELS,
  v3Selection: { endpoint: REPLICA_ENDPOINT, seal: REPLICA_SEAL.source, model: "exact-project", challenge: "fresh-nonce",
    authorization: "none", cacheHints: "none", exclude: "previous-labels", attempts: MAX_REPLICA_PICKS },
  transport: { endpoint: TINFOIL_GATEWAY_BASE_URL, tls: "TLS1.3-WebPKI", body: "worker-key-EHBP", sends: 1, rotation: "reject", seal: "X-Tinfoil-Seal: appraised worker", cache: "fresh-encrypted-cache_salt", responseCompleteness: "frames-only-SSE-finish_reason", replayProtection: "none" },
  metadataRecipient: "unattested inference-gateway.tinfoil.sh receives API key, model and headers",
})).digest("hex");
function gatewayModel(model: string) { return WORKER_MODELS.includes(model); }

/** Untrusted hints only; the local public release authority never comes from this catalog. */
export async function discoverGatewayWorkers(model: string, signal: AbortSignal, fetch = globalThis.fetch): Promise<string[]> {
  return (await gatewayCandidates(model, signal, fetch)).hosts;
}

async function gatewayCandidates(model: string, signal: AbortSignal, fetch = globalThis.fetch) {
  if (!gatewayModel(model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
  const bound = AbortSignal.any([signal, AbortSignal.timeout(10000)]);
  try {
    const response = await withAbort(fetchUpstream(fetch, "https://inference-gateway.tinfoil.sh/catalog", { signal: bound, redirect: "error", credentials: "omit" }, "evidence", "TEE_WORKER_DISCOVERY_UNAVAILABLE"), bound);
    const catalog = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, 2 * 1024 * 1024, bound))));
    const entry = record(catalog[model]);
    if (!workerProject(entry, model, classicRepo(model, true)) || !Array.isArray(entry.hosts) || !entry.hosts.length || entry.hosts.length > 128 ||
        entry.hosts.some(host => typeof host !== "string" || host.length > 253 || !WORKER_HOST.test(host))) throw new TeeError("TEE_WORKER_DISCOVERY_UNAVAILABLE");
    return { hosts: [...new Set(entry.hosts as string[])], v3: entry.repo === "" };
  } catch (error) { signal.throwIfAborted(); throw new TeeError("TEE_WORKER_DISCOVERY_UNAVAILABLE", undefined, error instanceof TeeError ? error.upstream : undefined); }
}

export async function openRatedGatewayTransport(...args: Parameters<typeof appraiseGatewayCandidates>) {
  const candidates = await appraiseGatewayCandidates(...args);
  return openBestWorker(candidates).catch(error => {
    if (candidates.length && candidates.every(c => c.security.requiresLocalGpuAppraisal)) markCheckedOnly(error);
    throw error;
  });
}

export async function appraiseGatewayCandidates(signal: AbortSignal, model: string, policy: SecurityPolicy,
  appraise = (model: string, host: string, signal: AbortSignal, expectedV3: boolean) => appraiseWorker({ model, host, expectedV3,
    signal: AbortSignal.any([signal, AbortSignal.timeout(120000)]), policy, attestationRelay: "inference-gateway.tinfoil.sh" }),
  selection: WorkerSelection = { dispatch: false },
) {
  if (!gatewayModel(model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
  const dispatch = selection.dispatch === true;
  let checkedOnly = !classicRepo(model, true) || selection.requiredGeneration === "v3";
  if (checkedOnly) requireV3Gateway(model, policy, dispatch);
  const workers = await collectPublicWorkers(model, signal, {
    ...selection,
    discover: async (model, signal) => {
      const candidates = await gatewayCandidates(model, signal);
      // Keep the catalog generation and project checks, but never pick a
      // v3 worker by host or fall back to host selection on failure.
      if (!candidates.v3) return candidates.hosts;
      if (selection.requiredGeneration === "classic") throw new TeeError("TEE_ENVELOPE_REJECTED");
      checkedOnly = true;
      return gatewayReplicas(model, policy, dispatch);
    },
    reachable: async hosts => hosts,
    appraise: (model, host, signal) => appraise(model, host, signal, false),
  }, policy, "tinfoil-gateway").catch(error => {
    if (error instanceof RouteRejection) error = new RouteRejection({ ...error.security, route: "tinfoil-gateway" });
    // Include discovery and deadline failures synthesized outside the picker.
    if (checkedOnly) markCheckedOnly(error);
    throw error;
  });
  return workers.map(worker => deferWorker(signal, worker, {
    ...worker.keys.security, route: "tinfoil-gateway", observed: [...worker.keys.security.observed,
      "TLS terminates at the unattested billing gateway, authenticated by WebPKI. It receives the API key, model and routing headers; bodies are sealed to the freshly appraised worker's own HPKE key.",
      "Gateway is a fallback when no equally strong direct worker qualifies: direct exposes the key and metadata to fewer parties.",
      `A 412 is terminal; its cause is not established. No resend. A new request performs fresh selection and appraisal${!worker.replica && policy.appraisal === "reuse" ? " unless appraisal=reuse keeps this one, which only a response read to its end does" : ""}.`,
      ...GATEWAY_LIMITATIONS,
    ],
  }, model, `${PUBLIC_BUILD_PROFILE_ID}-gateway`, gatewayAuthorityDigest,
    async () => {
      if (worker.replica) {
        requireV3Gateway(model, policy, dispatch);
        // Ratings validate admission and endpoint but must never acquire a
        // usable transport, even when sampled inside the qualified CLI.
        if (!dispatch) return { baseUrl: TINFOIL_GATEWAY_BASE_URL,
          fetch: async () => { throw new TeeError("TEE_REQUEST_REJECTED"); } };
      }
      return openEncryptedGatewayTransport(signal, worker.replica ?? worker.host, worker.keys, model, worker.keys.publicBuild.expiresAt);
    }));
}
