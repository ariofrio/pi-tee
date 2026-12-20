import { randomBytes } from "node:crypto";
import { assessRoute, deriveSecurity, recordFailure, checkGpuAppraisal as checkGpuPolicy, rateGpuAppraisal, runNvidiaVerifier, runNrasVerifier, parsePolicy, TeeError, fetchUpstream, readBoundedBody, type SecurityPolicy, type RouteSecurity } from "pi-tee-core";
import { GPU_POLICIES } from "./gpu-policy.js";
import { verifyPublicBuildArtifacts } from "./public-build.js";
import { assessGuestConfinement, guestSourceNow, type loadGuestSource } from "./guest-confinement.js";
export { CERTIFICATE_CHAINS, REQUIRED_CLAIMS } from "pi-tee-core";

import { classicRepo, INFERENCE_REPO, requireV3Gateway, V3_GATEWAY_QUALIFICATION, WORKER_CHECKS, WORKER_PROOFS, WORKER_HOST, v3Model } from "./worker-profile.js";
import { replicaPicker, ReplicaPolicyRejection } from "./replica.js";
import { verifyV3Artifacts } from "./v3-artifacts.js";
export { WORKER_HOST };

const MAX_EARLY_GPUS = Math.max(...Object.values(GPU_POLICIES).map(rule => rule.maxGpus));

function requireCondition(ok: unknown, code: string): asserts ok { if (!ok) throw new TeeError(code); }

type WorkerOptions = {
  model: string; host?: string; claimedTag?: string; expectedV3?: boolean; signal: AbortSignal; evidenceFetch?: typeof globalThis.fetch; nvidiaCollateralOrigin?: string;
  policy?: SecurityPolicy;
  /** External authenticated verifier seam; production uses the bundled helper. */
  verifyArtifacts?: typeof verifyPublicBuildArtifacts;
  attestationRelay?: "inference-gateway.tinfoil.sh";
  /** NVIDIA local verifier seam; production uses the bundled WebAssembly verifier. */
  verifyGpus?: typeof runNvidiaVerifier;
  /** Guest source seam for the report-only isolation criteria. */
  loadGuestSource?: typeof loadGuestSource;
};
type WorkerKeys = { tls: string; hpke: string; security: RouteSecurity; publicBuild: {
  checkedAt: number; expiresAt: number; workloadDigest: string; platformDigest: string;
  cvmManifestDigest: string; imageDigest: string; configDigest: string; platform: "tdx" | "sev-snp"; gpus: number;
} };

/**
 * Fresh public-build appraisal of one worker: CPU quote, release, guest,
 * container and runtime chain, then every CPU-bound GPU report. Returns the
 * quote-bound endpoint keys only after all of it passes.
 */
export async function appraiseWorker(options: WorkerOptions & { host: string }): Promise<WorkerKeys> {
  const classic = classicRepo(options.model, !!options.attestationRelay);
  requireCondition((classic || v3Model(options.model)) && WORKER_HOST.test(options.host), "TEE_REQUEST_REJECTED");
  requireCondition(options.expectedV3 !== true, "TEE_ENVELOPE_REJECTED");
  requireCondition(classic, "TEE_V3_QUALIFICATION_PENDING");
  const challengeAt = Date.now();
  const signal = AbortSignal.any([options.signal, AbortSignal.timeout(240000)]);
  signal.throwIfAborted();
  const nonce = randomBytes(32).toString("hex");
  requireCondition(options.attestationRelay === undefined || options.attestationRelay === "inference-gateway.tinfoil.sh", "TEE_REQUEST_REJECTED");
  const url = `https://${options.attestationRelay ?? options.host}/.well-known/tinfoil-attestation?nonce=${nonce}${options.attestationRelay ? `&enclave=${encodeURIComponent(options.host)}` : ""}`;
  const response = await fetchUpstream(options.evidenceFetch ?? globalThis.fetch, url, { signal, redirect: "error" }, "evidence", "TEE_ATTESTATION_REJECTED");
  const raw = new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, 2 * 1024 * 1024, signal));
  return appraiseEnvelope({ ...options, raw, nonce, challengeAt, signal, classic });
}

export function gatewayReplicas(model: string, policy: SecurityPolicy, dispatch = false) {
  requireV3Gateway(model, policy, dispatch);
  // The caller can require more, never less. In particular, the checked
  // ratings policy permits H2/G2; do not settle for either or return its keys.
  const strict = parsePolicy(V3_GATEWAY_QUALIFICATION.policy);
  const pick = replicaPicker(model, async evidence => {
    const keys = await appraiseEnvelope({ ...evidence, expectedV3: true, policy: strict });
    requireV3Gateway(model, policy, dispatch);
    requireCondition(assessRoute(policy, keys.security).accepted, "TEE_POLICY_ROUTE_REJECTED");
    return keys;
  });
  return async (signal: AbortSignal, deadline?: number) => {
    requireV3Gateway(model, policy, dispatch);
    return pick(signal, deadline);
  };
}

async function appraiseEnvelope(options: WorkerOptions & {
  raw: string; nonce: string; challengeAt: number; classic?: string; checkTime?: () => void;
}): Promise<WorkerKeys> {
  const { raw, nonce, challengeAt, signal, classic } = options;
  const envelope = JSON.parse(raw);
  const policy = options.policy ?? parsePolicy();
  const v3 = envelope?.collateral_format === "https://tinfoil.sh/predicate/attestation-collaterals/v3";
  requireCondition(options.expectedV3 === undefined || options.expectedV3 === v3, "TEE_ENVELOPE_REJECTED");
  if (v3) {
    requireCondition(options.host === undefined && !options.attestationRelay, "TEE_V3_QUALIFICATION_PENDING");
    requireV3Gateway(options.model, policy);
  }
  const verifyGpus = options.verifyGpus ?? runNvidiaVerifier;
  // NVIDIA's local verifier appraises the GPU section while the build chain
  // authenticates it through the CPU report. Its verdict is read only after
  // that, and the authenticated section is checked again before use. Until
  // then the section is unauthenticated, so it may start at most as many
  // verifiers as the largest admitted CVM has GPUs.
  const early = new AbortController();
  let pending: ReturnType<typeof runNvidiaVerifier> | undefined;
  // A replica CPU rejection can select another worker. Do not let it mask
  // a concurrent verifier failure: start GPU work only after CPU acceptance.
  if (options.host !== undefined && policy.gpu !== "unchecked" && policy.verifier === "local") {
    let items: any[] = [];
    try { items = JSON.parse(Buffer.from(envelope.device_evidence, "base64").toString("utf8")).items; } catch { /* Rejected after authentication. */ }
    if (Array.isArray(items) && items.length > 0 && items.length <= MAX_EARLY_GPUS && items.every(item => item?.evidence?.nonce === nonce)) {
      pending = verifyGpus({ evidence: items.map(item => item.evidence), nonce, signal: AbortSignal.any([signal, early.signal]), collateralOrigin: options.nvidiaCollateralOrigin });
      pending.catch(() => {});
    }
  }
  let stage: "inventory" | "deviceVerifier" | undefined;
  try {
    const repo = v3 ? INFERENCE_REPO : classic;
    requireCondition(repo, "TEE_ENVELOPE_REJECTED");
    const request = { raw, nonce, signal, repo, checkTime: options.checkTime, evidenceFetch: options.evidenceFetch, allowOutdated: policy.host !== "current" };
    const build = v3 ? await verifyV3Artifacts({ ...request, model: options.model, claimedTag: options.claimedTag })
      : await (options.verifyArtifacts ?? verifyPublicBuildArtifacts)(request);
    options.checkTime?.();
    requireCondition(build.repo === repo && (build.platform === "tdx" || build.platform === "sev-snp"), "TEE_PUBLIC_BUILD_REJECTED");
    if (v3) requireCondition(typeof build.machinePolicy === "string" && (build.hostLevel === 1 || build.hostLevel === 2), "TEE_PUBLIC_BUILD_REJECTED");
    requireCondition(typeof build.machinePolicy === "string" && build.machinePolicy.endsWith("-prod"), "TEE_CPU_POLICY_REJECTED");
    requireCondition(build.hostLevel === 1 || (build.hostLevel === 2 && policy.host !== "current"), "TEE_CPU_POLICY_REJECTED");
    // Report-only and never awaited: criteria come from a guest source this
    // process already verified, or one that finishes during GPU appraisal;
    // otherwise they are unknown and the lookup completes in the background.
    const guestSource = () => !v3 && typeof build.cvmCommit === "string" && /^[a-f0-9]{40}$/.test(build.cvmCommit)
      ? guestSourceNow({ commit: build.cvmCommit, fetch: options.evidenceFetch, load: options.loadGuestSource }) : undefined;
    guestSource();

    // The helper authenticated both section byte strings through the CPU report.
    stage = "inventory";
    const devices = JSON.parse(Buffer.from(envelope.device_evidence, "base64").toString("utf8"));
    const items: any[] = Array.isArray(devices.items) ? devices.items : [];
    const count = build.runtimeConfig.gpus;
    requireCondition(Number.isSafeInteger(count) && count >= 1, "TEE_GPU_POLICY_REJECTED");
    let rating: { gpu: 1 | 2 | 3; observed: string[] } = { gpu: 3, observed: ["GPU appraisal was not requested (gpu=unchecked)."] };
    if (policy.gpu !== "unchecked") {
      requireCondition(items.length === count, "TEE_GPU_POLICY_REJECTED");
      items.forEach((item, index) => requireCondition(item.id === `gpu${index}` && item.kind === "gpu" && item.vendor === "nvidia" &&
        item.format === "https://tinfoil.sh/format/nvidia-gpu-evidence/v1" && item.evidence?.nonce === nonce, "TEE_GPU_POLICY_REJECTED"));
      stage = "deviceVerifier";
      const evidence = items.map(item => item.evidence);
      options.checkTime?.();
      const checked = policy.verifier === "nras" ? await runNrasVerifier({ evidence, nonce, signal }) :
        await (pending ?? verifyGpus({ evidence, nonce, signal, collateralOrigin: options.nvidiaCollateralOrigin }));
      rating = rateGpuAppraisal(GPU_POLICIES, checked, evidence, nonce, count, { cpuFresh: true, completeCoverage: true, cpuHash: true });
    }
    stage = undefined;
    if (v3 && rating.gpu !== 1) {
      const error = rating.gpu === 2 ? new ReplicaPolicyRejection("TEE_GPU_POLICY_REJECTED") : new TeeError("TEE_GPU_POLICY_REJECTED");
      throw recordFailure(error, "devicePolicy", true);
    }
    const isolationCriteria = v3 ? undefined : assessGuestConfinement({ blobs: guestSource(), profile: build.runtimeConfig.profile });
    signal.throwIfAborted();
    const keys = JSON.parse(Buffer.from(envelope.crypto_material, "base64").toString("utf8")).items;
    const tls = keys.find((k: { id: string; format: string }) => k.id === "tls" && k.format === "https://tinfoil.sh/key/spki-fp-sha256/v1");
    const hpke = keys.find((k: { id: string; format: string }) => k.id === "hpke" && k.format === "https://tinfoil.sh/key/x25519-hpke/v1");
    requireCondition(/^[a-f0-9]{64}$/.test(tls?.data ?? "") && /^[a-f0-9]{64}$/.test(hpke?.data ?? ""), "TEE_ATTESTATION_REJECTED");
    const checkedAt = Date.now();
    // A slow appraisal cannot renew its original challenge or any release
    // witness. Handoff and TLS setup recheck this minimum before transmitting.
    const expiresAt = Math.min(checkedAt + 60000, challengeAt + 300000,
      v3 ? Date.parse(build.expiresAt) : Math.min(Date.parse(build.codeFreshness), Date.parse(build.platformFreshness)) + 7 * 86400000);
    requireCondition(Number.isSafeInteger(expiresAt) && expiresAt > checkedAt, "TEE_PUBLIC_SESSION_REJECTED");
    const security = deriveSecurity(WORKER_CHECKS, {
      workerGeneration: v3 ? "v3" : "classic", ...(v3 && { requiresLocalGpuAppraisal: true }),
      route: options.host === undefined || options.attestationRelay ? "tinfoil-gateway" : "tinfoil-direct", provider: "Tinfoil", isolationCriteria,
      observed: [options.host ?? "Gateway-selected v3 replica.", `${build.platform}; ${count} GPUs declared by the authenticated release.`, ...rating.observed,
        ...(build.hostLevel === 2 ? ["AMD firmware is below local floors; authenticated publisher minima and production restrictions still passed."] : []),
        "Intel OutOfDate TDX workers are unavailable under every policy: the pinned verifier rejects them during authentication.",
        "Tinfoil handling commitments have not been reviewed."],
    }, {
      model: options.model, expiresAt, hosts: [build.hostLevel],
      verified: rating.gpu === 3 ? WORKER_PROOFS : [...WORKER_PROOFS, "servingInventory"],
      gpu: policy.gpu === "unchecked" ? undefined : rating.gpu,
    });
    if (v3) requireCondition(assessRoute(policy, security).accepted, "TEE_POLICY_ROUTE_REJECTED");
    return { tls: tls.data, hpke: hpke.data, security, publicBuild: {
      checkedAt, expiresAt, workloadDigest: build.digest, platformDigest: build.platformDigest,
      cvmManifestDigest: build.cvmManifestDigest, imageDigest: build.containerBuild.imageDigest, configDigest: build.runtimeConfig.configDigest,
      platform: build.platform, gpus: count,
    } };
  } catch (error) {
    if (error instanceof TeeError && !error.upstream && !error.cause) {
      if (stage && error.code === "TEE_GPU_POLICY_REJECTED") recordFailure(error, stage, v3);
      else if (!stage && error.code === "TEE_CPU_POLICY_REJECTED") recordFailure(error, "cpuPolicy", v3);
    }
    throw error;
  } finally { early.abort(); }
}

/** Applies Tinfoil's GPU policy to NVIDIA's local verdict for every CPU-bound report. */
export function checkGpuAppraisal(checked: { code: number; stdout: string }, evidence: { arch?: unknown; evidence?: unknown }[], nonce: string, count: number) {
  checkGpuPolicy(GPU_POLICIES, checked, evidence, nonce, count);
}
