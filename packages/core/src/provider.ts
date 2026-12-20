import {
  createAssistantMessageEventStream, createProvider, envApiKeyAuth, lazyStream,
  openAICompletionsApi,
  type AssistantMessageEventStream, type Model, type Provider, type SimpleStreamOptions,
} from "@earendil-works/pi-ai/compat";
import { describeUpstream, parsePolicy, resolveModelVisibility, resolvePolicy, TeeError, upstreamFailure, type SecurityPolicy, type ModelVisibility, type PolicyMode, type UpstreamCause } from "./policy.js";
import { attainable, beginAssessment, markCheckedOnly, type EvidencePlan } from "./evidence.js";
import { assessRoute, compareRoutes, thresholdFailures, RouteFailure, RouteRejection, ROUTE_AXES, type RouteSecurity, type RouteDecision } from "./security.js";
import { entries } from "./catalog.js";
import { guardChatFetch, isNetworkFailure, readBoundedBody } from "./transport.js";

export interface SdkTransport {
  /** An adapter-owned endpoint selected after canonical-model preflight. */
  baseUrl?: string;
  /** Evidence expiry; dispatch must not trigger a new appraisal with different levels. */
  expiresAt?: number;
  fetch: typeof globalThis.fetch;
  dispose?(): void;
}

export interface PublicBuildAdmission {
  profile: string;
  model: string;
  authorityPolicyDigest: string;
  checkedAt: number;
  expiresAt: number;
  workloadDigest: string;
  platformDigest: string;
  cvmManifestDigest: string;
  imageDigest: string;
  configDigest: string;
}

export interface PublicBuildProfile {
  id: string;
  assumptions: readonly string[];
  authorityPolicyDigest: string;
  modelIds: readonly string[];
  baseUrl: string;
  /** Adapter-owned qualification; receives no prompt or API credential. */
  openSession(options: { signal: AbortSignal; model: TeeCatalogModel }): Promise<{ admission: PublicBuildAdmission; transport: SdkTransport }>;
}

export type TeeCatalogModel = Model<"openai-completions"> & {
  /** Discovery metadata only; not attestation or independent workload approval. */
  teeCapability?: "declared" | "unsupported" | "unknown";
  /** Adapter protocol support, distinct from the provider's TEE declaration. */
  sdkTransportAvailable?: boolean;
};

export interface ProviderDefinition {
  id: string;
  name: string;
  baseUrl: string;
  apiKeyEnv: string;
  policy?: PolicyMode;
  routes?: readonly TeeRouteDefinition[];
  /** Appraise independent routes concurrently. Fallback chains always run in order. */
  parallelRoutes?: boolean;
  parseCatalog(value: unknown, context: { fetch: typeof globalThis.fetch; signal: AbortSignal }): TeeCatalogModel[] | Promise<TeeCatalogModel[]>;
  requireDeclaredTee?: boolean;
  modelVisibility?: ModelVisibility;
  /** Startup metadata only; never persist it or count it as a fresh discovery. */
  bootstrapCatalog?: readonly TeeCatalogModel[];
  /** Reapply the canonical thinking map to top-level reasoning_effort after Pi hooks. */
  clampTopLevelEffort?: boolean;
  catalogFetch?: typeof globalThis.fetch;
  availableModelIds?: readonly string[];
  openSdkTransport(options: { apiKey: string; signal: AbortSignal; model: TeeCatalogModel }): Promise<SdkTransport>;
  assumptions: readonly string[];
  publicBuildProfile?: PublicBuildProfile;
  publicBuildProfiles?: readonly PublicBuildProfile[];
}

export interface ProviderReport {
  provider: string;
  policy: PolicyMode;
  lastRequest: "not-run" | "blocked" | "failed" | "sdk-accepted" | "public-build-accepted" | "aborted";
  reason?: string;
  /** Fixed status classes behind `reason`; never provider text. */
  upstream?: readonly UpstreamCause[];
  catalogModels: number;
  modelVisibility?: ModelVisibility;
  declaredTeeModels?: number;
  catalogCheckedAt?: number;
  catalogError?: "TEE_CATALOG_FAILED";
  assumptions: readonly string[];
  independentApproval: "not-established";
  protectedSession: "not-established";
  closedTrustSet: "not-established" | "profile-declared";
  publicBuildVerification: "not-established" | "profile-established";
  lastAdmission?: PublicBuildAdmission;
  settings?: SecurityPolicy;
  routeDecisions?: RouteDecision[];
}

interface RouteRequest {
  apiKey: string;
  signal: AbortSignal;
  model: TeeCatalogModel;
  policy: SecurityPolicy;
  remainingMs?: number;
  /** Absolute performance.now() cutoff; do not restart the dispatch clock. */
  callerDeadline?: number;
}

export interface RouteSession {
  security: RouteSecurity;
  admission?: PublicBuildAdmission;
  notes?: readonly string[];
  transport: SdkTransport;
}

/** A checked public worker, holding no transport or lease until selected. */
export interface PublicRouteCandidate {
  security: RouteSecurity;
  admission: PublicBuildAdmission;
  notes?: readonly string[];
  available(): boolean;
  openTransport(): Promise<SdkTransport>;
}

export interface TeeRouteDefinition {
  /** Skip this route if the named route qualified at least as strongly as its potential. */
  fallbackFor?: string;
  preferenceReason?: string;
  id: string;
  plan?: EvidencePlan;
  /** Compatibility for external adapters. Only used before appraisal. */
  potential?: RouteSecurity;
  modelIds?: readonly string[];
  /** Adapter-owned route availability; never persisted in catalog snapshots. */
  available?: (model: TeeCatalogModel) => boolean;
  limitations?: readonly string[];
  /** Appraise without prompt content; return the transport owning the checked keys.
   * Core rechecks actual levels and disposes every losing candidate session.
   * remainingMs is the dispatch budget, absent for independent ratings samples. */
  openSession(options: RouteRequest): Promise<RouteSession>;
  /** Dispatch only: retain bounded alternatives across other routes' appraisals.
   * Ratings still open and dispose an independent session via openSession. */
  appraiseCandidates?(options: Omit<RouteRequest, "apiKey">): Promise<readonly PublicRouteCandidate[]>;
}

export interface RatingsCatalog {
  modelIds: string[];
  routes: {
    id: string;
    canAppraise(policy: SecurityPolicy): boolean;
    appraise(id: string, mode: string, signal: AbortSignal): Promise<{ security: RouteSecurity; checkedAt: number }>;
  }[];
}

/** Why a validated live catalog ID has no corresponding route candidate. */
export class ModelUnavailable extends TeeError {
  constructor(readonly reason: "catalog" | "availableModelIds" | "route.modelIds") {
    super("TEE_MODEL_UNAVAILABLE");
  }
}

function checkAdmission(admission: PublicBuildAdmission | undefined, canonical: TeeCatalogModel) {
  if (admission) {
    const now = Date.now();
    if (admission.model !== canonical.id || !admission.profile || !/^[a-f0-9]{64}$/.test(admission.authorityPolicyDigest) ||
      ![admission.workloadDigest, admission.platformDigest, admission.cvmManifestDigest, admission.imageDigest, admission.configDigest].every(value => /^[a-f0-9]{64}$/.test(value)) ||
      !Number.isSafeInteger(admission.checkedAt) || !Number.isSafeInteger(admission.expiresAt) || admission.checkedAt > now + 1000 ||
      now - admission.checkedAt > 300000 || admission.expiresAt <= now || admission.expiresAt > admission.checkedAt + 300000)
      throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
  }
}

function expired(transport: SdkTransport | undefined) {
  const expires = transport?.expiresAt;
  return expires !== undefined && (!Number.isSafeInteger(expires) || Date.now() >= expires);
}

function checkEndpoint(baseUrl: string) {
  const endpoint = new URL(baseUrl);
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password || endpoint.search || endpoint.hash ||
      endpoint.pathname !== "/v1" || endpoint.href !== `${endpoint.origin}/v1`) throw new TeeError("TEE_REQUEST_REJECTED");
}

function preflight(route: TeeRouteDefinition, policy: SecurityPolicy) {
  if (route.plan && !route.potential) {
    const bound = attainable(route.plan, policy.gpu === "unchecked");
    const failures = thresholdFailures(policy, bound);
    return { bound, accepted: failures.length === 0, reason: failures.join("; ") };
  }
  if (!route.plan && route.potential) return { bound: route.potential, ...assessRoute(policy, route.potential) };
  throw new TeeError("TEE_POLICY_ROUTE_REJECTED");
}

// A rejected sample is consumable only by its originating ratings attempt.
// Rethrowing a validated exception is not a new appraisal.
const assessedRejections = new WeakMap<AbortSignal, { error: RouteRejection; security: RouteSecurity }>();
function policyRejection(signal: AbortSignal, security: RouteSecurity) {
  const error = new RouteRejection(security);
  if (security.requiresLocalGpuAppraisal) markCheckedOnly(error);
  assessedRejections.set(signal, { error, security: structuredClone(security) });
  return error;
}
export function rejectedAssessment(signal: AbortSignal, error: unknown) {
  const result = assessedRejections.get(signal);
  assessedRejections.delete(signal);
  if (!signal.aborted && result && result.error === error) return result.security;
}

function evaluateSession(route: TeeRouteDefinition, requestPolicy: SecurityPolicy, security: RouteSecurity) {
  const evaluated = assessRoute(requestPolicy, security);
  if (security.route !== route.id) { evaluated.accepted = false; evaluated.reason = "Adapter returned a different route identity"; }
  return evaluated;
}

const FOUR_HOURS = 4 * 60 * 60 * 1000;
const terminalCodes = new Set([
  "TEE_POLICY_ROUTE_REJECTED", "TEE_APPROVED_DEPLOYMENT_UNAVAILABLE", "TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE", "TEE_MODEL_UNAVAILABLE", "TEE_API_KEY_REQUIRED",
  "TEE_RUNTIME_UNSUPPORTED", "TEE_REQUEST_REJECTED", "TEE_RESPONSE_REJECTED", "TEE_BODY_TOO_LARGE",
  "TEE_MODEL_ATTESTATION_UNAVAILABLE", "TEE_MODEL_TRANSPORT_UNAVAILABLE", "TEE_TLS_KEY_REJECTED", "TEE_WORKLOAD_PIN_REJECTED", "TEE_ATTESTATION_REJECTED",
  "TEE_VERIFIER_ARTIFACT_REJECTED", "TEE_VERIFIER_PROCESS_REJECTED", "TEE_CPU_POLICY_REJECTED", "TEE_GPU_POLICY_REJECTED", "TEE_GPU_MODE_REJECTED", "TEE_PUBLIC_BUILD_REJECTED", "TEE_GPU_VERIFIER_LOCATION_REJECTED", "TEE_PUBLIC_SESSION_REJECTED", "TEE_PUBLIC_ARTIFACT_UNAVAILABLE",
]);

function upstreamOf(error: unknown): UpstreamCause | undefined {
  if (error instanceof TeeError && error.upstream) return error.upstream;
  return isNetworkFailure(error) ? { class: "connection failed" } : undefined;
}

/** Passes the body through unchanged, reporting a read failure's code and cause. */
function observeBody(response: Response, note: (error: unknown) => void): Response {
  if (!response.body) return response;
  const reader = response.body.getReader();
  return new Response(new ReadableStream<Uint8Array>({
    async pull(controller) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try { chunk = await reader.read(); } catch (error) { note(error); throw error; }
      if (chunk.done) controller.close();
      else controller.enqueue(chunk.value);
    },
    cancel: reason => reader.cancel(reason),
  }), { status: response.status, statusText: response.statusText, headers: response.headers });
}

// Fixed terminal errors suppress Pi provider/turn replay and discard partial
// content. Profile success declares the accepted contract, not independent approval.
function safeFailure(source: AssistantMessageEventStream, report: ProviderReport, rejection: () => string | undefined, signal: AbortSignal, admission: () => PublicBuildAdmission | undefined, failure: () => { code?: string; causes: readonly UpstreamCause[] }): AssistantMessageEventStream {
  const output = createAssistantMessageEventStream();
  void (async () => {
    for await (const event of source) {
      if (signal.aborted && event.type !== "error") {
        const message = event.type === "done" ? event.message : event.partial;
        report.lastRequest = "aborted";
        report.reason = "TEE_REQUEST_ABORTED";
        delete report.upstream;
        report.publicBuildVerification = report.closedTrustSet = "not-established";
        delete report.lastAdmission;
        output.push({ type: "error", reason: "aborted", error: { ...message, content: [], stopReason: "aborted", errorMessage: "TEE_REQUEST_ABORTED" } });
        break;
      }
      if (event.type === "error") {
        const known = event.error.errorMessage && terminalCodes.has(event.error.errorMessage) ? event.error.errorMessage : undefined;
        const aborted = signal.aborted || event.reason === "aborted";
        const failed = failure();
        const code = aborted ? "TEE_REQUEST_ABORTED" : rejection() ?? known ?? failed.code ?? "TEE_REQUEST_FAILED";
        report.lastRequest = aborted ? "aborted" : code === "TEE_APPROVED_DEPLOYMENT_UNAVAILABLE" || code === "TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE" ? "blocked" : "failed";
        report.reason = code;
        if (!aborted && failed.causes.length) report.upstream = [...new Map(failed.causes.map(cause => [describeUpstream(cause), cause])).values()];
        else delete report.upstream;
        report.publicBuildVerification = report.closedTrustSet = "not-established";
        delete report.lastAdmission;
        output.push({ ...event, reason: aborted ? "aborted" : "error", error: { ...event.error, content: [], stopReason: aborted ? "aborted" : "error", errorMessage: code } });
      } else {
        if (event.type === "done") {
          const accepted = admission();
          report.lastRequest = accepted ? "public-build-accepted" : "sdk-accepted";
          report.publicBuildVerification = accepted ? "profile-established" : "not-established";
          report.closedTrustSet = accepted ? "profile-declared" : "not-established";
          report.lastAdmission = accepted ? structuredClone(accepted) : undefined;
          delete report.reason;
          delete report.upstream;
        }
        output.push(event);
      }
    }
    output.end();
  })();
  return output;
}

export function createTeeProvider(definition: ProviderDefinition) {
  let mode = resolvePolicy(definition.policy);
  const publicProfiles = [
    ...(definition.publicBuildProfile ? [definition.publicBuildProfile] : []),
    ...(definition.publicBuildProfiles ?? []),
  ].map(profile => ({
    ...structuredClone({ id: profile.id, authorityPolicyDigest: profile.authorityPolicyDigest,
      modelIds: profile.modelIds, baseUrl: profile.baseUrl, assumptions: profile.assumptions }),
    openSession: profile.openSession,
  }));
  const profilesByModel = new Map<string, typeof publicProfiles[number]>();
  const profileIds = new Set<string>();
  for (const profile of publicProfiles) {
    let endpoint: URL;
    try { endpoint = new URL(profile.baseUrl); } catch { throw new TeeError("TEE_PUBLIC_PROFILE_INVALID"); }
    if (!profile.id?.trim() || !/^[a-f0-9]{64}$/.test(profile.authorityPolicyDigest) ||
        !profile.modelIds?.length || !profile.modelIds.every(id => typeof id === "string" && id.trim()) ||
        !profile.assumptions?.length || !profile.assumptions.every(value => typeof value === "string" && value.trim()) ||
        endpoint.protocol !== "https:" || endpoint.username || endpoint.password || endpoint.search || endpoint.hash ||
        endpoint.href !== `${endpoint.origin}/v1`) throw new TeeError("TEE_PUBLIC_PROFILE_INVALID");
    if (profileIds.has(profile.id)) throw new TeeError("TEE_PUBLIC_PROFILE_INVALID");
    profileIds.add(profile.id);
    for (const id of profile.modelIds) {
      if (profilesByModel.has(id)) throw new TeeError("TEE_PUBLIC_PROFILE_INVALID");
      profilesByModel.set(id, profile);
    }
  }
  let policyEpoch = 0;
  let visibility = resolveModelVisibility(definition.modelVisibility);
  let catalog: readonly TeeCatalogModel[] = [];
  let checkedAt: number | undefined;
  const report: ProviderReport = {
    provider: definition.id, policy: mode, lastRequest: "not-run", catalogModels: 0,
    assumptions: definition.assumptions, independentApproval: "not-established", protectedSession: "not-established", closedTrustSet: "not-established", publicBuildVerification: "not-established",
  };
  const active = new Set<AbortController>();
  const api = openAICompletionsApi();
  updateReport();

  const streams = {
    stream: (model: Model<"openai-completions">, context: Parameters<typeof api.stream>[1], options?: Parameters<typeof api.stream>[2]) =>
      run(model, options, (canonical, guarded) => api.stream(canonical, context, guarded)),
    streamSimple: (model: Model<"openai-completions">, context: Parameters<typeof api.streamSimple>[1], options?: SimpleStreamOptions) =>
      run(model, options, (canonical, guarded) => api.streamSimple(canonical, context, guarded)),
  };

  // Potential levels only filter prompt-free preflight. The final guarded fetch
  // rechecks policy epoch and admission lifetime after payload hooks; selection
  // cannot transfer a losing session's keys or weaken a failed route's policy.
  function run(
    requested: Model<"openai-completions">,
    options: SimpleStreamOptions | undefined,
    invoke: (model: Model<"openai-completions">, options: SimpleStreamOptions) => AssistantMessageEventStream,
  ) {
    const controller = new AbortController();
    const requestPolicy = parsePolicy(mode);
    const requestMode = requestPolicy.code === "public-release" ? "public-builds" : "trust-provider-and-host";
    const requestEpoch = policyEpoch;
    let admission: PublicBuildAdmission | undefined;
    let rejection: string | undefined;
    let failure: string | undefined;
    const causes: UpstreamCause[] = [];
    // Records a fixed code and cause class from a session or transport failure; never its message.
    const note = (error: unknown) => {
      if (signal.aborted) return;
      if (error instanceof TeeError && terminalCodes.has(error.code)) failure ??= error.code;
      const cause = upstreamOf(error);
      if (cause) causes.push(cause);
    };
    let transport: SdkTransport | undefined;
    const requestedTimeout = options?.timeoutMs;
    const timeout = typeof requestedTimeout === "number" && Number.isFinite(requestedTimeout) && requestedTimeout >= 0 ? Math.min(Math.floor(requestedTimeout), 600_000) : 600_000;
    const deadline = performance.now() + timeout;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(timeout), ...(options?.signal ? [options.signal] : [])]);
    // The event loop can deliver timeout callbacks after a route resolves.
    const checkDeadline = () => {
      if (performance.now() >= deadline) controller.abort();
      signal.throwIfAborted();
    };
    active.add(controller);
    const source = lazyStream(requested, async () => {
      delete report.routeDecisions;
      checkDeadline();
      if (!definition.routes && requestMode === "public-builds" && publicProfiles.length === 0) throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
      if (!definition.routes && requestMode === "public-builds" && requestPolicy.egress === "none") throw new TeeError("TEE_POLICY_ROUTE_REJECTED");
      const canonical = canonicalModel(catalog, requested);
      if (requestMode === "trust-provider-and-host" && !transportAvailable(canonical)) throw new TeeError("TEE_MODEL_TRANSPORT_UNAVAILABLE");
      const apiKey = options?.apiKey;
      if (!apiKey) throw new TeeError("TEE_API_KEY_REQUIRED");
      let captured: { baseUrl?: string; fetch: typeof globalThis.fetch };
      if (definition.routes) {
        const decisions: RouteDecision[] = [];
        // Tag by the adapter entry point, never by properties on an untrusted result.
        type Choice = { lazy: false; session: RouteSession } | { lazy: true; session: PublicRouteCandidate };
        const groups: { route: TeeRouteDefinition; choices: Choice[]; decision: RouteDecision }[] = [];
        const eager: SdkTransport[] = [];
        try {
          const routes = definition.routes;
          // Recheck at each comparison: a later route's appraisal can
          // outlive the first worker's evidence or its cache generation.
          const strongest = (a: Choice, b: Choice) => compareRoutes(a.session.security, b.session.security);
          const checkedAdmission = (choice: Choice) => {
            const value = choice.session.admission;
            if (choice.lazy && (!value || !Object.hasOwn(choice.session, "admission") || "transport" in choice.session))
              throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
            checkAdmission(value, canonical);
            return value;
          };
          const current = (route: TeeRouteDefinition, choices: Choice[]) => choices.filter(choice => {
            if (!evaluateSession(route, requestPolicy, choice.session.security).accepted) return false;
            if (!choice.lazy) return !expired(choice.session.transport) &&
              (!choice.session.admission || choice.session.admission.expiresAt > Date.now());
            if (!choice.session.available()) return false;
            try { checkedAdmission(choice); } catch { return false; }
            return true;
          }).sort(strongest)[0];
          const appraise = async (route: TeeRouteDefinition) => {
            checkDeadline();
            if (!routeAvailable(route, canonical)) return;
            const preferred = route.fallbackFor && groups.find(group => group.route.id === route.fallbackFor);
            const best = preferred && current(preferred.route, preferred.choices);
            const possible = preflight(route, requestPolicy);
            if (best && compareRoutes(best.session.security, possible.bound) <= 0) {
              decisions.push({ route: route.id, accepted: false, picked: false, reason: `Not appraised: ${route.fallbackFor} qualifies. ${route.preferenceReason ?? "Preferred route qualifies."}`, trusts: [], gaps: [] });
              return;
            }
            if (!possible.accepted) {
              decisions.push({ route: route.id, accepted: false, picked: false, reason: `Cannot qualify: ${possible.reason}`, trusts: [], gaps: [] });
              return;
            }
            const assessment = beginAssessment(route.plan, canonical.id, !!route.appraiseCandidates, requestPolicy);
            try {
              const request = { signal, model: structuredClone(canonical), policy: requestPolicy,
                callerDeadline: deadline, remainingMs: Math.max(0, deadline - performance.now()) };
              let offers: readonly Choice[];
              if (route.appraiseCandidates) {
                const candidates = await assessment.run(() => route.appraiseCandidates!(request));
                offers = candidates.flatMap(session => {
                  const choice = { lazy: true, session } as const;
                  if (typeof session?.available !== "function" || typeof session.openTransport !== "function") return [];
                  // Expiry or a bad receipt excludes this worker, not its live siblings.
                  try { checkedAdmission(choice); assessment.validate(session); } catch { return []; }
                  return [choice];
                });
                if (candidates.length && !offers.length) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
              } else {
                const session = await assessment.run(() => route.openSession({ ...request, apiKey }));
                eager.push(session.transport);
                assessment.validate(session);
                offers = [{ lazy: false, session }];
              }
              const choices = offers.filter(choice => evaluateSession(route, requestPolicy, choice.session.security).accepted)
                .sort(strongest);
              const first = (choices[0] ?? offers[0])?.session;
              if (!first) throw new TeeError("TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE");
              const decision = { ...evaluateSession(route, requestPolicy, first.security), picked: false, notes: first.notes };
              decisions.push(decision);
              if (choices.length) groups.push({ route, choices, decision });
            } catch (error) {
              signal.throwIfAborted();
              const rejected = error instanceof RouteRejection && error.security.route === route.id &&
                (!route.plan || assessment.rejected(error.security)) ? assessRoute(requestPolicy, error.security) : undefined;
              const notes = error instanceof RouteFailure && error.route === route.id ? error.notes : undefined;
              const cause = upstreamOf(error);
              if (cause) causes.push(cause);
              const code = `${error instanceof TeeError ? error.code : "TEE_ATTESTATION_REJECTED"}${cause ? ` (upstream: ${describeUpstream(cause)})` : ""}`;
              decisions.push(rejected && !rejected.accepted ? { ...rejected, picked: false, notes } : { route: route.id, accepted: false, picked: false, reason: [code, ...(route.limitations ?? [])].join("; "), notes, trusts: [], gaps: [] });
            }
          };
          if (definition.parallelRoutes && !routes.some(route => route.fallbackFor)) {
            // Drain even on abort so finally owns every returned session. Completion
            // order must not change the configured tie-break or the status order.
            const results = await Promise.allSettled(routes.map(appraise));
            const failed = results.find(result => result.status === "rejected");
            if (failed) throw failed.reason;
            const order = (id: string) => routes.findIndex(route => route.id === id);
            decisions.sort((a, b) => order(a.route) - order(b.route));
            groups.sort((a, b) => order(a.route.id) - order(b.route.id));
          } else {
            for (const route of routes) await appraise(route);
          }
          checkDeadline();
          const sessions: Choice[] = [];
          for (const { route, choices, decision } of groups) {
            const best = current(route, choices);
            if (!best) {
              decision.accepted = false;
              decision.reason = "TEE_PUBLIC_SESSION_REJECTED";
              continue;
            }
            Object.assign(decision, evaluateSession(route, requestPolicy, best.session.security), { notes: best.session.notes });
            sessions.push(best);
          }
          sessions.sort(strongest);
          const picked = sessions.shift();
          report.routeDecisions = decisions;
          if (!picked) throw new TeeError(groups.length ? "TEE_PUBLIC_SESSION_REJECTED" : "TEE_POLICY_ROUTE_REJECTED");
          checkDeadline();
          const verified = checkedAdmission(picked);
          admission = verified && Object.freeze(structuredClone(verified));
          // Selection ends here. No retry or fallback on open, expiry or send failure.
          transport = picked.lazy ? await picked.session.openTransport() : picked.session.transport;
          checkDeadline();
          checkAdmission(admission, canonical);
          if (expired(transport)) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
          captured = { baseUrl: transport.baseUrl, fetch: transport.fetch };
          const { security } = picked.session;
          for (const decision of decisions.filter(d => d.accepted)) {
            decision.picked = decision.route === security.route;
            const other = sessions.find(s => s.session.security.route === decision.route)?.session.security;
            const axis = other && ROUTE_AXES.find(axis => security[axis] !== other[axis]);
            decision.reason = decision.picked
              ? `Picked: meets all thresholds; strongest by code, then host, gpu, egress${sessions.length ? " among qualifying routes" : " (only qualifying route)"}`
              : `Qualified; ${security.route} preferred${axis ? ` on ${axis}` : " with equal levels (stable route order)"}`;
          }
        } finally { for (const other of eager) if (other !== transport) other.dispose?.(); }
      } else if (requestMode === "public-builds") {
        const publicProfile = profilesByModel.get(canonical.id);
        if (!publicProfile) throw new TeeError("TEE_MODEL_UNAVAILABLE");
        const session = await publicProfile.openSession({ signal, model: structuredClone(canonical) }).catch((error: unknown) => {
          const cause = upstreamOf(error);
          if (cause && !signal.aborted) causes.push(cause);
          throw error;
        });
        transport = session.transport;
        captured = { baseUrl: transport.baseUrl, fetch: transport.fetch };
        admission = Object.freeze(structuredClone(session.admission));
        const now = Date.now();
        if (admission.profile !== publicProfile.id || admission.model !== canonical.id ||
          admission.authorityPolicyDigest !== publicProfile.authorityPolicyDigest || !/^[a-f0-9]{64}$/.test(admission.authorityPolicyDigest) ||
          ![admission.workloadDigest, admission.platformDigest, admission.cvmManifestDigest, admission.imageDigest, admission.configDigest].every(value => /^[a-f0-9]{64}$/.test(value)) ||
          !Number.isSafeInteger(admission.checkedAt) || !Number.isSafeInteger(admission.expiresAt) ||
          admission.checkedAt > now + 1000 || now - admission.checkedAt > 300000 ||
          admission.expiresAt <= now || admission.expiresAt > admission.checkedAt + 300000 ||
          captured.baseUrl !== publicProfile.baseUrl) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
      } else {
        // Non-public dispatch requires an explicitly rated route; no legacy SDK bypass.
        throw new TeeError("TEE_POLICY_ROUTE_REJECTED");
      }
      checkDeadline();
      const baseUrl = captured.baseUrl ?? definition.baseUrl;
      checkEndpoint(baseUrl);
      const ownedFetch = captured.fetch;
      const fetch = guardChatFetch({
        topLevelEfforts: definition.clampTopLevelEffort ? { ...canonical.thinkingLevelMap } : undefined,
        fetch: async (input, init) => {
          checkDeadline();
          if (requestEpoch !== policyEpoch || (admission && Date.now() >= admission.expiresAt) || expired(transport)) {
            rejection = "TEE_PUBLIC_SESSION_REJECTED";
            throw new TeeError(rejection);
          }
          let response: Response;
          try { response = await ownedFetch(input, init); } catch (error) { note(error); throw error; }
          if (!response.ok) causes.push(upstreamFailure("TEE_REQUEST_FAILED", response.status).upstream!);
          return observeBody(response, note);
        }, endpoint: `${baseUrl}/chat/completions`, model: canonical.id,
        apiKey, signal, onRejection: () => { rejection = "TEE_REQUEST_REJECTED"; },
      });
      return invoke({ ...canonical, baseUrl }, { ...options, signal, fetch, maxRetries: 0, headers: undefined, sessionId: undefined, cacheRetention: "none" });
    });
    const result = safeFailure(source, report, () => rejection, signal, () => admission, () => ({ code: failure, causes }));
    void result.result().then(() => {
      active.delete(controller);
      transport?.dispose?.();
    });
    return result;
  }

  const base = createProvider<"openai-completions">({
    id: definition.id, name: definition.name, baseUrl: definition.baseUrl,
    models: [], api: streams,
    auth: { apiKey: envApiKeyAuth(`${definition.name} API key`, [definition.apiKeyEnv]) },
  });
  const provider: Provider<"openai-completions"> = {
    ...base,
    getModels: () => structuredClone(selectableCatalog()),
    getAllModels: () => structuredClone(selectableCatalog()),
    // Publish a new checkedAt only on actual revalidation. Returning cached models
    // through a generic fetchModels hook would slide the native freshness window.
    refreshModels: async (context) => {
      if (context.stored && (checkedAt === undefined || (context.stored.checkedAt ?? 0) > checkedAt)) {
        // Stored metadata never chooses the transport origin or caller headers.
        const restored = context.stored.models.filter((entry): entry is Model<"openai-completions"> =>
          entry.provider === definition.id && entry.api === "openai-completions" && typeof entry.id === "string");
        await context.publish({ update: () => { catalog = restored.map((entry) => ({ ...entry, baseUrl: definition.baseUrl, headers: undefined })); checkedAt = context.stored?.checkedAt; updateReport(); } });
      }
      if (checkedAt !== undefined && (context.stored?.checkedAt ?? 0) < checkedAt) {
        await context.publish({ persist: { models: [...catalog], checkedAt } });
      }
      if (!context.allowNetwork || context.signal.aborted) return;
      if (!context.force && checkedAt !== undefined && Date.now() - checkedAt < FOUR_HOURS) return;
      let models: Model<"openai-completions">[];
      try { models = await fetchCatalog(context.signal); }
      catch { report.catalogError = "TEE_CATALOG_FAILED"; throw new TeeError("TEE_CATALOG_FAILED"); }
      const now = Date.now();
      await context.publish({
        persist: { models, checkedAt: now },
        update: () => { catalog = models; checkedAt = now; delete report.catalogError; updateReport(); },
      });
    },
  };

  function canonicalModel(models: readonly TeeCatalogModel[], requested: { id: string; provider: string }) {
    const canonical = models.find(entry => entry.id === requested.id);
    if (!canonical || requested.provider !== definition.id) throw new ModelUnavailable("catalog");
    if (definition.availableModelIds && !definition.availableModelIds.includes(canonical.id)) throw new ModelUnavailable("availableModelIds");
    if (definition.requireDeclaredTee && canonical.teeCapability !== "declared") throw new TeeError("TEE_MODEL_ATTESTATION_UNAVAILABLE");
    return canonical;
  }

  function routeAvailable(route: TeeRouteDefinition, model: TeeCatalogModel) {
    return (!route.modelIds || route.modelIds.includes(model.id)) && (route.available?.(model) ?? model.sdkTransportAvailable !== false);
  }

  function transportAvailable(model: TeeCatalogModel) {
    return definition.routes ? definition.routes.some(route => routeAvailable(route, model)) : model.sdkTransportAvailable !== false;
  }

  function selectableCatalog() {
    if (definition.routes) return visibleCatalog().filter(entry => definition.routes!.some(route =>
      (!route.modelIds || route.modelIds.includes(entry.id)) && (visibility === "all" || routeAvailable(route, entry)) && preflight(route, parsePolicy(mode)).accepted));
    if (parsePolicy(mode).code !== "public-release") return visibleCatalog().filter(entry => visibility === "all" || entry.sdkTransportAvailable !== false);
    if (parsePolicy(mode).code === "public-release") return parsePolicy(mode).egress === "none" ? [] : visibleCatalog().filter(entry => profilesByModel.has(entry.id));
    return [];
  }

  function visibleCatalog() {
    return catalog.filter((entry) => (!definition.availableModelIds || definition.availableModelIds.includes(entry.id)) &&
      (!definition.requireDeclaredTee || visibility === "all" || entry.teeCapability === "declared")).map((entry) => {
      if (parsePolicy(mode).code !== "public-release" && entry.teeCapability === "declared" && !transportAvailable(entry)) {
        return { ...entry, name: `${entry.name} [TEE declared; SDK transport unavailable]` };
      }
      if (!definition.requireDeclaredTee || entry.teeCapability === "declared") return entry;
      const label = entry.teeCapability === "unsupported" ? "non-TEE" : "TEE unknown";
      return { ...entry, name: `${entry.name} [${label}; inference blocked]` };
    });
  }

  function updateReport() {
    report.settings = parsePolicy(mode);
    report.assumptions = parsePolicy(mode).code === "public-release" && publicProfiles.length ?
      [...new Set(publicProfiles.flatMap(profile => profile.assumptions.map(assumption =>
        publicProfiles.length > 1 ? `[${profile.id}] ${assumption}` : assumption)))] : definition.assumptions;
    report.catalogModels = catalog.length;
    report.catalogCheckedAt = checkedAt;
    if (definition.requireDeclaredTee) {
      report.modelVisibility = visibility;
      report.declaredTeeModels = catalog.filter((entry) => entry.teeCapability === "declared").length;
    }
  }

  async function fetchCatalog(signal: AbortSignal, observe?: (value: unknown) => void) {
    const bounded = AbortSignal.any([signal, AbortSignal.timeout(8000)]);
    const response = await (definition.catalogFetch ?? globalThis.fetch)(`${definition.baseUrl}/models`, { signal: bounded, redirect: "error" });
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      throw upstreamFailure("TEE_CATALOG_FAILED", response.status, "evidence");
    }
    const bytes = await readBoundedBody(response.body, 2 * 1024 * 1024, bounded);
    const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    observe?.(value);
    return structuredClone(await definition.parseCatalog(value, {
      fetch: definition.catalogFetch ?? globalThis.fetch, signal: bounded,
    }));
  }

  return {
    provider,
    /** Independent prompt-free samples, including otherwise skipped fallbacks.
     * Never return a transport or publish this catalog as a Pi snapshot. */
    async discoverRatings(apiKey: string | undefined, signal: AbortSignal): Promise<RatingsCatalog> {
      let modelIds: string[] = [];
      const models = await fetchCatalog(signal, value => { modelIds = entries(value).map(raw => raw.id as string); });
      const routes = (definition.routes ?? []).map(route => ({
        id: route.id, canAppraise: (policy: SecurityPolicy) => preflight(route, policy).accepted,
        async appraise(id: string, mode: string, signal: AbortSignal) {
          signal.throwIfAborted();
          assessedRejections.delete(signal);
          const model = canonicalModel(models, { id, provider: definition.id });
          if (route.modelIds && !route.modelIds.includes(id)) throw new ModelUnavailable("route.modelIds");
          if (!routeAvailable(route, model)) throw new TeeError("TEE_MODEL_TRANSPORT_UNAVAILABLE");
          if (!apiKey) throw new TeeError("TEE_API_KEY_REQUIRED");
          const policy = parsePolicy(mode);
          if (policy.verifier !== "local" || policy.appraisal !== "per-request") throw new TeeError("TEE_POLICY_INVALID");
          if (!preflight(route, policy).accepted) throw new TeeError("TEE_POLICY_ROUTE_REJECTED");
          const assessment = beginAssessment(route.plan, model.id, false, policy);
          const session = await assessment.run(() => route.openSession({ apiKey, signal, model: structuredClone(model), policy }))
            .catch(error => {
              signal.throwIfAborted();
              if (error instanceof RouteRejection && error.security.route === route.id &&
                  assessment.rejected(error.security) && !assessRoute(policy, error.security).accepted)
                throw policyRejection(signal, error.security);
              throw error;
            });
          try {
            try {
              signal.throwIfAborted();
              assessment.validate(session);
              if (session.security.route !== route.id) throw new TeeError("TEE_POLICY_ROUTE_REJECTED");
              checkAdmission(session.admission, model);
              checkEndpoint(session.transport.baseUrl ?? definition.baseUrl);
              if (expired(session.transport)) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
              if (!evaluateSession(route, policy, session.security).accepted) {
                if (route.plan) throw policyRejection(signal, session.security);
                throw new RouteRejection(session.security);
              }
              return { security: structuredClone(session.security), checkedAt: session.admission?.checkedAt ?? Date.now() };
            } finally { session.transport.dispose?.(); }
          } catch (error) {
            if (session.security?.requiresLocalGpuAppraisal === true) markCheckedOnly(error);
            throw error;
          }
        },
      }));
      return { modelIds, routes };
    },
    async initializeCatalog(signal = AbortSignal.timeout(8000)) {
      if (definition.bootstrapCatalog) {
        if (checkedAt === undefined) catalog = structuredClone(definition.bootstrapCatalog);
        updateReport();
        return;
      }
      try { catalog = await fetchCatalog(signal); }
      catch { report.catalogError = "TEE_CATALOG_FAILED"; throw new TeeError("TEE_CATALOG_FAILED"); }
      checkedAt = Date.now();
      delete report.catalogError;
      updateReport();
    },
    setPolicy(value: string) {
      const next = resolvePolicy(value);
      if (next !== mode) { policyEpoch++; for (const controller of active) controller.abort(); }
      mode = next;
      report.policy = next;
      updateReport();
      report.lastRequest = "not-run";
      report.publicBuildVerification = report.closedTrustSet = "not-established";
      delete report.lastAdmission;
      delete report.routeDecisions;
      delete report.reason;
    },
    setModelVisibility(value: string) {
      visibility = resolveModelVisibility(value);
      updateReport();
    },
    getReport: (): ProviderReport => structuredClone(report),
    getDiscoveredModels: () => visibleCatalog().map((entry) => ({
      id: entry.id, name: entry.name,
      ...(definition.requireDeclaredTee ? { teeCapability: entry.teeCapability ?? "unknown" } : {}),
      ...(entry.sdkTransportAvailable !== undefined ? { sdkTransportAvailable: entry.sdkTransportAvailable } : {}),
      selectable: (parsePolicy(mode).code === "public-release" || transportAvailable(entry)) && selectableCatalog().some(model => model.id === entry.id) && (!definition.requireDeclaredTee || entry.teeCapability === "declared"),
    })),
  };
}
