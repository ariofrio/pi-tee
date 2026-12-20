import { execFileSync } from "node:child_process";
import { readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs, parseEnv } from "node:util";
import {
  assessmentDetails, rejectedAssessment, failureStage, assessRoute, EligibilityFailure, DEFAULT_POLICY, isolationLevel, isNetworkFailure, ModelUnavailable, parsePolicy, POLICY_VALUES,
  POSITIONS, RouteRejection, TeeError, type createTeeProvider, type RouteSecurity, type RatingsCatalog,
} from "pi-tee-core";
import { createChutesProvider } from "../packages/chutes/src/index.js";
import { retryAfterMs } from "../packages/chutes/src/transport.js";
import { createNearProvider } from "../packages/nearai/src/index.js";
import { createPrivatemodeProvider } from "../packages/privatemode/src/index.js";
import { createTinfoilProvider } from "../packages/tinfoil/src/index.js";

type Integration = ReturnType<typeof createTeeProvider>;
const permissive = "trust-provider-and-host";
// The weakest thresholds that still *perform* GPU appraisal. An unchecked
// sample alone could never establish Tier 1, even on a G1 worker.
const checked = "trust-provider-and-host,host=outdated-firmware,gpu=gaps";

function tightestPolicy(security: RouteSecurity, weakest: string) {
  for (const position of POSITIONS) {
    const defaults = parsePolicy(position);
    const settings: string[] = [position];
    // A public route can miss the public-build refinements but still meet
    // fixed-private thresholds. Below public-release, egress=any is forced.
    const providerTrust = defaults.code !== "public-release";
    for (const axis of ["code", "egress", "host", "gpu"] as const) {
      const minimum = !providerTrust ? 1 : axis === "code" ? 2 : axis === "egress" ? 3 : 1;
      const value = POLICY_VALUES[axis][Math.max(minimum, security[axis]) - 1];
      if (value !== defaults[axis]) settings.push(`${axis}=${value}`);
    }
    try {
      const mode = settings.join(",");
      const policy = parsePolicy(mode);
      if (assessRoute(policy, security).accepted) return mode;
    } catch (error) {
      if (!(error instanceof TeeError && error.code === "TEE_POLICY_INVALID")) throw error;
    }
  }
  return weakest;
}

function failure(error: unknown, fallback = "TEE_ATTESTATION_REJECTED") {
  const code = (e: unknown) => e instanceof TeeError && /^TEE_[A-Z0-9_]{1,96}$/.test(e.code) ? e.code : undefined;
  let upstream = error instanceof TeeError ? error.upstream : undefined;
  let cause: string | undefined;
  const seen = new Set([error]);
  let inner = error instanceof Error ? error.cause : undefined;
  while (inner instanceof Error && !seen.has(inner)) {
    seen.add(inner);
    if (inner instanceof TeeError) {
      cause = code(inner) ?? cause;
      upstream ??= inner.upstream;
    }
    inner = inner.cause;
  }
  return {
    code: code(error) ?? fallback,
    reason: error instanceof ModelUnavailable ? error.reason : null,
    cause: cause ?? null,
    upstream: upstream ? { class: upstream.class, status: upstream.status }
      : isNetworkFailure(error) ? { class: "connection failed" } : null,
  };
}

function levels(security: RouteSecurity) {
  return { A: security.code, H: security.host, G: security.gpu, X: security.egress, I: isolationLevel(security) };
}

function evidence(version: 1 | 2, security?: RouteSecurity, error?: unknown) {
  if (version === 1) return {};
  const stage = failureStage(error)?.stage;
  const gate = error instanceof EligibilityFailure ? error.gate : undefined;
  const blocked = gate === "profile" || gate === "suite" || gate === "runtime" || gate === "route" || gate === "mode" ? gate :
    error instanceof ModelUnavailable ? "model" : error instanceof TeeError && error.code === "TEE_API_KEY_REQUIRED" ? "credential" :
    error instanceof TeeError && error.code === "TEE_MODEL_TRANSPORT_UNAVAILABLE" ? "transport" : null;
  return { evidence: {
    eligibility: { blocked, generation: security?.workerGeneration === "v3" ? "v3" : security?.workerGeneration === "classic" ? "classic" : null },
    appraisal: security ? error ? "policy_rejected" : "authenticated" : blocked ? "not_run" : stage ? "rejected" : "incomplete",
    axes: assessmentDetails(security, blocked ? undefined : error),
  } };
}

async function sample(provider: string, model: string, route: RatingsCatalog["routes"][number], version: 1 | 2) {
  const identity = { provider, model, route: route.id };
  const qualifies = (mode: string, security: RouteSecurity) =>
    security.route === route.id && assessRoute(parsePolicy(mode), security).accepted &&
      (security.build === undefined || [1, 2, 3, 4].includes(security.build)) &&
      (security.review === undefined || [1, 2, 3].includes(security.review));
  const modes = route.canAppraise(parsePolicy(checked)) ? [checked, permissive] : [permissive];
  const attempts = [];
  for (const mode of modes) {
    const signal = AbortSignal.timeout(600_000);
    try {
      const { security, checkedAt } = await route.appraise(model, mode, signal);
      if (!qualifies(mode, security)) throw new RouteRejection(security);
      const mostPermissivePolicy = qualifies(permissive, security) ? permissive : qualifies(checked, security) ? checked : null;
      if (!mostPermissivePolicy) throw new RouteRejection(security);
      return { ...identity, ...evidence(version, security), levels: levels(security), admitted: true, tier1: qualifies(DEFAULT_POLICY, security),
        tightestPolicy: tightestPolicy(security, mostPermissivePolicy), mostPermissivePolicy,
        evidenceAt: new Date(checkedAt).toISOString(), checkedAt: new Date().toISOString(), policy: mode, error: null, attempts };
    } catch (error) {
      const detail = failure(signal.aborted ? new TeeError("TEE_REQUEST_ABORTED") : error);
      const verified = rejectedAssessment(signal, error);
      const rejected = verified && verified.route === route.id ? verified : undefined;
      const diagnostics = evidence(version, rejected, signal.aborted ? new TeeError("TEE_REQUEST_ABORTED") : error);
      attempts.push({ policy: mode, error: detail, ...diagnostics });
      if (mode === permissive || failureStage(error)?.checkedOnly || error instanceof EligibilityFailure || detail.upstream || ["TEE_API_KEY_REQUIRED", "TEE_MODEL_UNAVAILABLE",
        "TEE_MODEL_TRANSPORT_UNAVAILABLE", "TEE_MODEL_ATTESTATION_UNAVAILABLE", "TEE_REQUEST_ABORTED"].includes(detail.code)) {
        const observed = rejected ? levels(rejected) : null;
        return { ...identity, ...diagnostics, levels: observed, admitted: false, tier1: false, tightestPolicy: null, mostPermissivePolicy: null,
          evidenceAt: observed ? new Date().toISOString() : null, checkedAt: new Date().toISOString(), policy: mode, error: detail, attempts };
      }
    }
  }
  throw Error("No appraisal policy");
}

export async function ratingsReport(integrations: Integration[], credential: (provider: string) => string | undefined | Promise<string | undefined>, commit: string, schemaVersion: 1 | 2 = 1) {
  const rows: Awaited<ReturnType<typeof sample>>[] = [];
  const catalogErrors = [];
  const startedAt = new Date().toISOString();
  for (const integration of integrations) {
    const { provider } = integration.getReport();
    const key = await credential(provider);
    let catalog: RatingsCatalog;
    try {
      catalog = await integration.discoverRatings(key, AbortSignal.timeout(15_000));
      if (!catalog.modelIds.length || !catalog.routes.length) throw new TeeError("TEE_CATALOG_FAILED");
    } catch (error) {
      catalogErrors.push({ provider, error: failure(error, "TEE_CATALOG_FAILED") });
      continue;
    }
    for (const id of catalog.modelIds) {
      for (const route of catalog.routes) rows.push(await sample(provider, id, route, schemaVersion));
    }
  }
  return { schemaVersion, commit, startedAt, finishedAt: new Date().toISOString(), defaultPolicy: DEFAULT_POLICY, catalogErrors, rows };
}

// Serialize calls *at the network seam*, including adapter-internal candidate
// loops, retries and background GitHub lookups. Never synthesize evidence.
export function rateLimitedFetch(network: typeof fetch, now = Date.now,
  wait = (ms: number, signal?: AbortSignal) => delay(ms, undefined, { signal })): typeof fetch {
  const gates = new Map<string, { tail: Promise<void>; next: number; stopped: boolean }>();
  let github = 60;
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const chutes = url.hostname === "api.chutes.ai";
    const gh = url.hostname === "api.github.com";
    if (!chutes && !gh && url.hostname !== "kdsintf.amd.com") return network(input, init);
    const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
    const gate = gates.get(url.hostname) ?? { tail: Promise.resolve(), next: 0, stopped: false };
    gates.set(url.hostname, gate);
    const request = gate.tail.then(async () => {
      signal?.throwIfAborted();
      if (gate.stopped) throw new TeeError("TEE_ATTESTATION_REJECTED", undefined, { class: "rate-limited" });
      const pause = gate.next - now();
      if (pause > 2_147_483_647 || (gh && github <= 0)) throw new TeeError("TEE_PUBLIC_ARTIFACT_UNAVAILABLE");
      if (pause > 0) await wait(pause, signal);
      signal?.throwIfAborted();
      if (gh) github--;
      if (chutes && url.pathname.endsWith("/evidence")) gate.next = now() + 2050;
      const response = await network(input, init);
      const remaining = response.headers.get("x-ratelimit-remaining");
      if (gh && remaining && /^\d+$/.test(remaining)) github = Math.min(github, Number(remaining));
      if (response.status === 429 || response.status === 503 || (gh && response.status === 403)) {
        const retry = retryAfterMs(response.headers.get("retry-after"), now());
        if (retry !== undefined) gate.next = Math.max(gate.next, now() + retry);
        else if (gh) github = 0;
        else if (response.status === 429) gate.stopped = true;
      }
      return response;
    });
    gate.tail = request.then(() => {}, () => {});
    return request;
  };
}

async function main() {
  const { values: { out, evidence } } = parseArgs({ options: { out: { type: "string" }, evidence: { type: "boolean" } } });
  if (!out) throw Error();
  const commit = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  execFileSync("git", ["diff", "--quiet", "HEAD", "--", "packages", "scripts", "package-lock.json", "package.json"]);
  // Do not opt into a different manifest authority via the caller's environment.
  if (process.env.PI_PRIVATEMODE_MANIFEST_MODE || process.env.PI_PRIVATEMODE_MANIFEST_PATH) throw Error();
  globalThis.fetch = rateLimitedFetch(globalThis.fetch);
  const options = { policy: DEFAULT_POLICY };
  const integrations = [createTinfoilProvider(options), createNearProvider(options), createChutesProvider(options), createPrivatemodeProvider(options)];
  const keys: string[] = [];
  const report = await ratingsReport(integrations, async provider => {
    const name = provider.toUpperCase() + "_API_KEY";
    const key = process.env[name] ?? await readFile(join(homedir(), ".config/secrets", provider), "utf8")
      .then(data => parseEnv(data)[name], () => undefined);
    if (key) keys.push(key);
    return key;
  }, commit, evidence ? 2 : 1);
  const json = JSON.stringify(report, null, 2) + "\n";
  if (keys.some(key => json.includes(key))) throw Error();
  const temp = out + "." + process.pid;
  await writeFile(temp, json, { flag: "wx", mode: 0o600 });
  await rename(temp, out);
  if (report.catalogErrors.length || report.rows.some(row => row.error?.code === "TEE_API_KEY_REQUIRED")) process.exitCode = 2;
}

if (import.meta.main) main().catch(() => {
  console.error("Ratings failed. Check --out, build, clean checkout and manifest settings.");
  process.exitCode = 1;
});
