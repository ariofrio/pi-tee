import { AsyncLocalStorage } from "node:async_hooks";
import { isDeepStrictEqual } from "node:util";
import { parsePolicy, TeeError, type SecurityPolicy } from "./policy.js";
import { compareRoutes, ISOLATION_CRITERIA, isolationLevel, thresholdFailures, type RouteSecurity, type Thresholds } from "./security.js";

// One plan describes checks that can succeed together on one path. A closure
// covers all plaintext/key holders, never just an observed image or a tag.
const PROOFS = ["fixedRecipients", "publicClosure", "metadataOnly", "noEgress", "servingInventory", "deviceCommitment", "imageBinding", "componentRelease"] as const;
type Proof = typeof PROOFS[number];
export interface EvidencePlan {
  readonly anchor: "worker" | "coordinator" | "router";
  readonly required: readonly Proof[];
  readonly optional?: readonly Proof[];
  readonly devices: "unsupported" | "diagnostic" | "appraised";
}

function requireEvidence(ok: unknown): asserts ok {
  if (!ok) throw new TeeError("TEE_ATTESTATION_REJECTED");
}

export function evidencePlan(plan: EvidencePlan): EvidencePlan {
  const checks = [...plan.required, ...plan.optional ?? []];
  requireEvidence(new Set(checks).size === checks.length && checks.every(c => PROOFS.includes(c)) &&
    ["worker", "coordinator", "router"].includes(plan.anchor) && ["unsupported", "diagnostic", "appraised"].includes(plan.devices));
  return Object.freeze({ ...plan, required: Object.freeze([...plan.required]), optional: Object.freeze([...plan.optional ?? []]) });
}

// These are verifier outputs, not provider JSON. Only call at the successful
// authentication boundary of the session owning this challenge and these keys.
interface VerifiedInputs {
  model?: string;
  expiresAt?: number;
  hosts: readonly (1 | 2)[] | "authenticated-coordinator";
  verified: readonly Proof[];
  gpu?: 1 | 2 | 3;
  coordinatorFloors?: boolean;
  diagnostics?: readonly ("verified" | "unverified")[];
}

type Status = "verified" | "unverified" | "unsupported" | "not_checked" | "not_applicable" | "failed";
const CHECKS = [...PROOFS, "cpuPolicy", "cpuBinding", "servingFreshness", "hostFloors", "devices", "devicePolicy", "componentFloors"] as const;
export type Criteria = Readonly<Record<typeof CHECKS[number], Status>>;

function levels(anchor: EvidencePlan["anchor"], proofs: readonly Proof[], host: 1 | 2 | undefined, gpu?: 1 | 2 | 3): Thresholds {
  // publicClosure means the implemented logged, hosted publisher workflow
  // over the whole release chain. It establishes neither review nor egress.
  const released = proofs.includes("publicClosure");
  const coverage = anchor === "worker" && proofs.includes("servingInventory");
  return {
    code: released ? 1 : proofs.includes("fixedRecipients") ? 2 : 3,
    ...(released && { build: 3, review: 3 }),
    host: anchor === "worker" && host ? host : 3,
    gpu: !coverage || !gpu || gpu === 3 ? 3 : gpu === 1 && proofs.includes("deviceCommitment") ? 1 : 2,
    egress: !released ? 3 : proofs.includes("noEgress") ? 1 : proofs.includes("metadataOnly") ? 2 : 3,
  };
}

/** An optimistic bound for filtering only. No CPU verdict, identity or session. */
export function attainable(plan: EvidencePlan, unchecked = false) {
  return levels(plan.anchor, [...plan.required, ...plan.optional ?? []], 1, !unchecked && plan.devices === "appraised" ? 1 : undefined);
}

export function canAppraise(plan: EvidencePlan, policy: string | SecurityPolicy) {
  return thresholdFailures(typeof policy === "string" ? parsePolicy(policy) : policy, attainable(plan)).length === 0;
}

export function optimalCandidate(plan: EvidencePlan, policy: SecurityPolicy, candidate: RouteSecurity) {
  return compareRoutes(candidate, attainable(plan, policy.gpu === "unchecked")) <= 0;
}

// One scope per adapter invocation, including competing requests for the same
// model. Never accept a serialized report or a previous invocation's session.
type Session = import("./provider.js").RouteSession | import("./provider.js").PublicRouteCandidate;
type Scope = { lazy: boolean; reuse: boolean; sessions: WeakSet<Session> };
const active = new AsyncLocalStorage<Scope>();
type Receipt = { plan: EvidencePlan; model?: string; snapshot: RouteSecurity; scope?: Scope; expiresAt?: number; bound?: boolean };
const receipts = new WeakMap<Criteria, Receipt>();
const leases = new WeakMap<object, Receipt>();

function receiptFor(security: RouteSecurity) {
  const receipt = security.evidence && receipts.get(security.evidence);
  requireEvidence(receipt);
  const expected = receipt.snapshot;
  for (const field of ["route", "provider", "workerGeneration", "requiresLocalGpuAppraisal", "cpuVerified",
    "code", "host", "gpu", "egress", "build", "review"] as const) requireEvidence(expected[field] === security[field]);
  requireEvidence(isDeepStrictEqual(expected.isolationCriteria, security.isolationCriteria));
  return receipt;
}

/** Called at construction, before the adapter hands the session to core. */
export function bindAssessment<T extends Session>(session: T, classicKeys?: object): T {
  const scope = active.getStore();
  // Standalone adapter calls cannot mint offers for core. During independent
  // ratings a lazy worker is internal; only the opened session is handed off.
  if (!scope || scope.lazy !== ("openTransport" in session)) return session;
  const receipt = receiptFor(session.security);
  if (receipt.scope !== scope) {
    // Only the original classic key object, still under its original deadline.
    // The adapter additionally checks the exclusive response-complete lease.
    requireEvidence(scope.lazy && scope.reuse && classicKeys && leases.get(classicKeys) === receipt &&
      session.security.workerGeneration === "classic" && receipt.expiresAt === session.admission?.expiresAt &&
      receipt.expiresAt !== undefined && receipt.expiresAt > Date.now());
  } else {
    requireEvidence(!receipt.bound);
    receipt.bound = true;
    if (classicKeys && scope.reuse && session.security.workerGeneration === "classic") leases.set(classicKeys, receipt);
  }
  if ("transport" in session) Object.freeze(session.transport);
  if (session.admission) Object.freeze(session.admission);
  Object.freeze(session.security);
  scope.sessions.add(session);
  return Object.freeze(session);
}

export function beginAssessment(plan: EvidencePlan | undefined, model: string, lazy: boolean, policy: SecurityPolicy) {
  const scope: Scope = { lazy, reuse: policy.appraisal === "reuse", sessions: new WeakSet() };
  function check(security: RouteSecurity) {
    const receipt = receiptFor(security);
    requireEvidence(receipt.plan === plan && (plan?.anchor === "router" || receipt.model === model));
    return receipt;
  }
  return {
    run: <T>(work: () => Promise<T>) => plan ? active.run(scope, work) : work(),
    validate(session: Session) {
      if (!plan) return;
      requireEvidence(scope.sessions.has(session));
      const { expiresAt } = check(session.security);
      if (expiresAt !== undefined) {
        // Admission and transport deadlines remain enforced through send.
        // Neither a new transport nor a new admission can extend the proof.
        const deadline = Math.min(session.admission?.expiresAt ?? Infinity,
          "transport" in session ? session.transport.expiresAt ?? Infinity : Infinity);
        if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() || !Number.isSafeInteger(deadline) || deadline > expiresAt)
          throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
      }
    },
    rejected(security: RouteSecurity) {
      if (!plan) return false;
      try {
        const receipt = check(security);
        return receipt.scope === scope && !receipt.bound && receipt.expiresAt !== undefined &&
          Number.isSafeInteger(receipt.expiresAt) && receipt.expiresAt > Date.now();
      } catch { return false; }
    },
  };
}

// Failure stages are recorded at verifier boundaries, never inferred from
// arbitrary messages or promoted to positive evidence.
type Stage = "cpuPolicy" | "inventory" | "devicePolicy" | "deviceVerifier";
const failures = new WeakMap<Error, { stage?: Stage; checkedOnly: boolean }>();
export function recordFailure<T extends Error>(error: T, stage: Stage, checkedOnly: boolean): T {
  failures.set(error, Object.freeze({ stage, checkedOnly }));
  return error;
}
/** An interrupted check may have a mandatory sampling mode but no verdict. */
export function markCheckedOnly(error: unknown) {
  if (error instanceof Error) failures.set(error, Object.freeze({ ...failures.get(error), checkedOnly: true }));
}
export function failureStage(error: unknown) {
  return error instanceof Error ? failures.get(error) : undefined;
}

function partial(stage: Stage, name: keyof Criteria): Status {
  if (name === "cpuBinding") return "unverified";
  if (name === "hostFloors") return "unverified";
  if (name === "cpuPolicy") return stage === "cpuPolicy" ? "failed" : "unverified";
  if (stage === "cpuPolicy") return "not_checked";
  if (name === "publicClosure" || name === "deviceCommitment") return "unverified";
  if (name === "servingInventory") return stage === "inventory" ? "failed" : "unverified";
  if (stage === "inventory") return "not_checked";
  if (name === "devices") return "unverified";
  if (name === "devicePolicy") return stage === "devicePolicy" ? "failed" : "unverified";
  return "not_checked";
}

export function deriveSecurity(plan: EvidencePlan,
  identity: Pick<RouteSecurity, "route" | "provider" | "observed" | "workerGeneration" | "requiresLocalGpuAppraisal" | "isolationCriteria">,
  { hosts, verified, gpu, diagnostics, coordinatorFloors, model, expiresAt }: VerifiedInputs): RouteSecurity {
  const supported = [...plan.required, ...plan.optional ?? []];
  requireEvidence(plan.anchor === "coordinator" ? hosts === "authenticated-coordinator" :
    Array.isArray(hosts) && hosts.length > 0 && [...hosts].every(h => h === 1 || h === 2));
  requireEvidence(Array.isArray(verified) && new Set(verified).size === verified.length &&
    [...verified].every(p => supported.includes(p)) && plan.required.every(p => verified.includes(p)));
  requireEvidence(gpu === undefined || (plan.devices === "appraised" && (gpu === 1 || gpu === 2 || gpu === 3)));
  requireEvidence(diagnostics === undefined || (plan.devices === "diagnostic" && Array.isArray(diagnostics) &&
    [...diagnostics].every(d => d === "verified" || d === "unverified")));
  const host = hosts === "authenticated-coordinator" ? undefined : hosts.includes(2) ? 2 : 1;
  const serving = plan.anchor === "worker";
  const proofs = Object.fromEntries(PROOFS.map(p => [p, verified.includes(p) ? "verified" : supported.includes(p) ? "unverified" : "unsupported"])) as Record<Proof, Status>;
  const evidence: Criteria = {
    ...proofs,
    servingInventory: plan.devices === "appraised" && gpu === undefined ? "not_checked" : proofs.servingInventory,
    cpuPolicy: "verified", cpuBinding: "verified", servingFreshness: serving ? "verified" : "unsupported",
    hostFloors: serving ? host === 1 ? "verified" : "unverified" : "unsupported",
    componentFloors: plan.anchor === "worker" ? "not_applicable" : (plan.anchor === "router" ? host === 1 : coordinatorFloors === true) ? "verified" : "unverified",
    devices: plan.devices === "unsupported" ? "unsupported" : diagnostics?.length ? diagnostics.includes("unverified") ? "unverified" : "verified"
      : gpu === undefined ? "not_checked" : gpu === 3 ? "unverified" : "verified",
    devicePolicy: plan.devices !== "appraised" ? "unsupported" : gpu === undefined ? "not_checked" : gpu === 1 ? "verified" : "unverified",
  };
  const result = { ...identity, ...levels(plan.anchor, verified, host, gpu), cpuVerified: true, evidence: Object.freeze(evidence) };
  if (result.isolationCriteria) result.isolationCriteria = Object.freeze(result.isolationCriteria.map(c => Object.freeze({ ...c })));
  receipts.set(evidence, { plan, model, expiresAt, scope: active.getStore(), snapshot: { ...result } });
  return result;
}

/** The report never copies observed strings, raw proofs or provider-supplied keys. */
export function assessmentDetails(security?: RouteSecurity, error?: unknown) {
  const failure = failureStage(error)?.stage;
  const absent = error === undefined || failure ? "not_checked" : "unverified";
  const level = (n: number | undefined, max = 3) => n !== undefined && Number.isInteger(n) && n >= 1 && n <= max ? n : null;
  function check(name: keyof Criteria): Status {
    if (!security && failure) return partial(failure, name);
    const status = security?.evidence?.[name];
    switch (status) {
      case "verified": case "unverified": case "unsupported": case "not_checked": case "not_applicable": case "failed": return status;
      default: return security ? "unverified" : absent;
    }
  }
  const refinement = !security || security.code === 1 ? check("publicClosure") : "not_applicable";
  const isolation = security && isolationLevel(security);
  const criteria = Object.fromEntries(Object.keys(ISOLATION_CRITERIA).map(id => {
    if (!security) return [id, absent];
    if (security.code !== 1 || !security.cpuVerified) return [id, "unsupported"];
    const items = security.isolationCriteria?.filter(item => item.id === id) ?? [];
    if (items.some(item => item.status === "fails")) return [id, "failed"];
    return [id, items.length && items.every(item => item.status === "meets") ? "verified" : "unverified"];
  })) as Record<keyof typeof ISOLATION_CRITERIA, Status>;
  return {
    A: { level: level(security?.code), criteria: { publicClosure: check("publicClosure"), fixedRecipients: check("fixedRecipients"),
      imageBinding: check("imageBinding"), componentRelease: check("componentRelease") } },
    H: { level: level(security?.host), criteria: { cpuPolicy: check("cpuPolicy"), cpuBinding: check("cpuBinding"), servingFreshness: check("servingFreshness"),
      hostFloors: check("hostFloors"), componentFloors: check("componentFloors") } },
    G: { level: level(security?.gpu), criteria: { devices: check("devices"), servingInventory: check("servingInventory"),
      deviceCommitment: check("deviceCommitment"), devicePolicy: check("devicePolicy") } },
    X: { level: level(security?.egress), criteria: { metadataOnly: check("metadataOnly"), noEgress: check("noEgress") } },
    B: { level: security?.code === 1 ? level(security.build, 4) : null, criteria: { publisherWorkflow: refinement } },
    S: { level: security?.code === 1 ? level(security.review) : null, criteria: { independentReview: refinement === "verified" ? "unsupported" : refinement } },
    I: { level: isolation ?? null, criteria },
  };
}

export class EligibilityFailure extends TeeError {
  constructor(readonly gate: "profile" | "suite" | "runtime" | "route" | "mode") {
    super(gate === "mode" ? "TEE_POLICY_ROUTE_REJECTED" : "TEE_V3_QUALIFICATION_PENDING");
  }
}
