import { randomBytes } from "node:crypto";
import { assessRoute, compareRoutes, deriveSecurity, evidencePlan, optimalCandidate, entries, fetchUpstream, MAX_REQUEST_BYTES, readBoundedBody, record, RouteRejection, TeeError, webPkiTlsFetch, withAbort,
  type RouteSecurity, type SecurityPolicy, type SdkTransport } from "pi-tee-core";
import { CHUTES_API_URL, CHUTES_BASE_URL, parseChutesCatalog, UUID } from "./catalog.js";
import { createE2eeRequest, decryptE2eeStream } from "./crypto.js";
import { base64, verifyChutesInstance, type CpuSeams } from "./evidence.js";

export const CHUTES_CHECKS = evidencePlan({ anchor: "worker", required: [], optional: ["imageBinding", "deviceCommitment"], devices: "unsupported" });

export interface ChutesSeams { fetch?: typeof globalThis.fetch; invoke?: typeof globalThis.fetch; cpu?: CpuSeams }

// Time left on the invocation tokens, after a rate-limit wait, for evidence, appraisal and dispatch.
const RATE_WAIT_MARGIN_MS = 15000;

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/** An RFC 9110 HTTP-date (IMF-fixdate, rfc850-date or asctime-date) in epoch milliseconds, else undefined. */
function httpDate(value: string, now: number) {
  let fields: { day: string; date: string; month: string; year: number; time: string; weekdays: string[] } | undefined;
  let match: RegExpExecArray | null;
  if ((match = /^([A-Z][a-z]{2}), (\d{2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}:\d{2}:\d{2}) GMT$/.exec(value)))
    fields = { day: match[1]!, date: match[2]!, month: match[3]!, year: Number(match[4]), time: match[5]!, weekdays: DAYS };
  else if ((match = /^([A-Z][a-z]+), (\d{2})-([A-Z][a-z]{2})-(\d{2}) (\d{2}:\d{2}:\d{2}) GMT$/.exec(value))) {
    // RFC 9110 §5.6.7: a two-digit year more than 50 years ahead is the most recent past year with those digits.
    const current = new Date(now).getUTCFullYear();
    let year = Math.floor(current / 100) * 100 + Number(match[4]);
    if (year > current + 50) year -= 100;
    fields = { day: match[1]!, date: match[2]!, month: match[3]!, year, time: match[5]!, weekdays: LONG_DAYS };
  } else if ((match = /^([A-Z][a-z]{2}) ([A-Z][a-z]{2}) ([ \d]\d) (\d{2}:\d{2}:\d{2}) (\d{4})$/.exec(value)))
    fields = { day: match[1]!, date: match[3]!.trim(), month: match[2]!, year: Number(match[5]), time: match[4]!, weekdays: DAYS };
  if (!fields) return undefined;
  const [hour, minute, second] = fields.time.split(":").map(Number) as [number, number, number];
  const month = MONTHS.indexOf(fields.month);
  const at = Date.UTC(fields.year, month, Number(fields.date), hour, minute, second);
  const parsed = new Date(at);
  if (month < 0 || hour > 23 || minute > 59 || second > 60 || parsed.getUTCDate() !== Number(fields.date) ||
    parsed.getUTCMonth() !== month || fields.weekdays[parsed.getUTCDay()] !== fields.day) return undefined;
  return at;
}

/**
 * Retry-After in milliseconds: all digits are delta-seconds (leading zeros allowed), anything else must be an
 * HTTP-date, and a past date is zero. Undefined, which ends the request, for anything else or an unsafe size.
 */
export function retryAfterMs(value: string | null, now = Date.now()) {
  if (value === null) return undefined;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && Number.isSafeInteger(seconds * 1000) ? seconds * 1000 : undefined;
  }
  const at = httpDate(trimmed, now);
  return at === undefined ? undefined : Math.max(0, at - now);
}

function sleep(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    const abort = () => { clearTimeout(timer); reject(signal.reason); };
    const timer = setTimeout(() => { signal.removeEventListener("abort", abort); resolve(); }, ms);
    signal.addEventListener("abort", abort, { once: true });
  });
}

export function chutesInvocationFetch(endpoint: string, expiresAt: number): typeof globalThis.fetch { return webPkiTlsFetch(endpoint, expiresAt); }

export async function openChutesTransport(apiKey: string, model: string, signal: AbortSignal, policy: SecurityPolicy, seams: ChutesSeams = {}): Promise<SdkTransport & { security: RouteSecurity }> {
  const controller = new AbortController();
  const bound = AbortSignal.any([signal, controller.signal, AbortSignal.timeout(60000)]);
  const network = seams.fetch ?? globalThis.fetch;
  const json = async (url: string, authenticated = false, onHeaders?: (headers: Headers) => void) => {
    const observed: typeof globalThis.fetch = onHeaders ? async (input, init) => {
      const response = await network(input, init);
      onHeaders(response.headers);
      return response;
    } : network;
    const response = await withAbort(fetchUpstream(observed, url, { signal: bound, redirect: "error", headers: {
      accept: "application/json", "cache-control": "no-cache, no-store", ...(authenticated ? { authorization: `Bearer ${apiKey}` } : {}),
    } }, "evidence", "TEE_ATTESTATION_REJECTED"), bound);
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, 32 * 1024 * 1024, bound)));
  };
  try {
    // Resolve again even for a persisted Pi catalog; provider labels never authenticate a key.
    const catalog = await json(`${CHUTES_BASE_URL}/models`);
    if (!parseChutesCatalog(catalog).some(entry => entry.id === model)) throw new TeeError("TEE_MODEL_UNAVAILABLE");
    const chute = entries(catalog).find(entry => entry.id === model)!.chute_id as string;
    const discoveryAt = Date.now();
    const discovery = await json(`${CHUTES_API_URL}/e2e/instances/${chute}`, true);
    if (!Array.isArray(discovery.instances) || !discovery.instances.length || discovery.instances.length > 256 ||
      !Number.isFinite(discovery.nonce_expires_in) || discovery.nonce_expires_in <= 0) throw new TeeError("TEE_ATTESTATION_REJECTED");
    const invocationExpiry = discoveryAt + Math.min(discovery.nonce_expires_in, 55) * 1000;
    let chosen: { id: string; publicKey: string; token: string; challengeAt: number; security: RouteSecurity } | undefined;
    let rejected: RouteSecurity | undefined;
    let unavailable: unknown;
    let rateWaited: number | undefined;
    const discoveredIds = new Set<string>();
    for (const value of discovery.instances) {
      bound.throwIfAborted();
      const item = record(value);
      const id = String(item.instance_id);
      if (!UUID.test(id) || discoveredIds.has(id)) throw new TeeError("TEE_ATTESTATION_REJECTED");
      discoveredIds.add(id);
      if (!Array.isArray(item.nonces) || typeof item.nonces[0] !== "string" || !/^[A-Za-z0-9_.:-]{1,4096}$/.test(item.nonces[0])) continue;
      // Chutes serves a chute's all-instance evidence to each caller at most once a minute, so each
      // candidate gets its own fresh challenge on the single-instance route.
      let challengeAt: number, nonce: string, evidence: Record<string, unknown> | undefined;
      for (;;) {
        challengeAt = Date.now();
        nonce = randomBytes(32).toString("hex");
        let wait: number | undefined;
        try {
          evidence = record(await json(`${CHUTES_API_URL}/instances/${id}/evidence?nonce=${nonce}`, true,
            headers => { wait = retryAfterMs(headers.get("retry-after")); }));
          break;
        } catch (error) {
          bound.throwIfAborted();
          if (!(error instanceof TeeError && error.upstream?.status === 429)) { unavailable ??= error; break; }
          // Every instance shares the account's evidence budget, so another candidate cannot help.
          // Wait once per request, only while the invocation tokens would outlast the retry.
          if (rateWaited !== undefined || wait === undefined || Date.now() + wait + RATE_WAIT_MARGIN_MS > invocationExpiry) throw error;
          rateWaited = wait;
          await sleep(wait, bound);
        }
      }
      if (!evidence) continue;
      if (evidence.instance_id !== undefined && evidence.instance_id !== null && evidence.instance_id !== id) continue;
      const publicKey = String(item.e2e_pubkey);
      let rating: Awaited<ReturnType<typeof verifyChutesInstance>>;
      try { rating = await verifyChutesInstance(evidence, publicKey, nonce, bound, seams.cpu, { chuteId: chute, configId: item.config_id }); }
      catch { bound.throwIfAborted(); continue; }
      const security = deriveSecurity(CHUTES_CHECKS, { route: "chutes-e2ee", provider: "Chutes",
        observed: [...rating.observed, `Selected instance ${id}; fresh nonce, ML-KEM-768 key and host TLS SPKI authenticated locally.`,
          "Reported GPUs do not establish the full serving set; GPU reports are not appraised and NRAS is not used.",
          ...rateWaited === undefined ? [] : [`Waited ${Math.ceil(rateWaited / 1000)} s for Chutes' evidence rate limit (Retry-After) before a fresh challenge.`]] },
        { model, expiresAt: Math.floor(Math.min(invocationExpiry, challengeAt + 60000)), hosts: [rating.host], verified: rating.workloadBound ? ["imageBinding", "deviceCommitment"] : [] });
      if (!assessRoute(policy, security).accepted) { rejected ??= security; continue; }
      if (!chosen || compareRoutes(security, chosen.security) < 0) chosen = { id, publicKey, token: item.nonces[0], challengeAt, security };
      if (optimalCandidate(CHUTES_CHECKS, policy, chosen.security)) break;
    }
    if (!chosen) { if (rejected) throw new RouteRejection(rejected); throw unavailable ?? new TeeError("TEE_ATTESTATION_REJECTED"); }
    const expiresAt = Math.floor(Math.min(invocationExpiry, chosen.challengeAt + 60000));
    if (Date.now() >= expiresAt) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
    const selected = chosen;
    const invoke = seams.invoke ?? chutesInvocationFetch(`${CHUTES_API_URL}/e2e/invoke`, expiresAt);
    let used = false;
    let responseSecret: Uint8Array | undefined;
    // The preflight deadline ends at dispatch. A live response instead follows caller cancellation.
    const responseBound = AbortSignal.any([signal, controller.signal]);
    return {
      security: selected.security, baseUrl: CHUTES_BASE_URL, expiresAt,
      dispose: () => { controller.abort(); responseSecret?.fill(0); },
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const callSignal = AbortSignal.any([responseBound, request.signal]);
        callSignal.throwIfAborted();
        if (used || Date.now() >= expiresAt || request.url !== `${CHUTES_BASE_URL}/chat/completions` || request.method !== "POST") throw new TeeError("TEE_REQUEST_REJECTED");
        used = true;
        const bytes = await readBoundedBody(request.body, MAX_REQUEST_BYTES, callSignal);
        const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
        if (payload.model !== model || payload.stream !== true) throw new TeeError("TEE_REQUEST_REJECTED");
        base64(selected.publicKey, 1184);
        const sealed = createE2eeRequest(selected.publicKey, payload);
        responseSecret = sealed.responseSecret;
        callSignal.throwIfAborted();
        if (Date.now() >= expiresAt) throw new TeeError("TEE_PUBLIC_SESSION_REJECTED");
        try {
          const response = await withAbort(fetchUpstream(invoke, `${CHUTES_API_URL}/e2e/invoke`, {
            method: "POST", body: new Uint8Array(sealed.body), signal: callSignal, redirect: "error",
            headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/octet-stream",
              "X-Chute-Id": chute, "X-Instance-Id": selected.id, "X-E2E-Nonce": selected.token,
              "X-E2E-Stream": "true", "X-E2E-Path": "/v1/chat/completions" },
          }, "request", "TEE_RESPONSE_REJECTED"), callSignal);
          return decryptE2eeStream(response, sealed.responseSecret, callSignal);
        } catch (error) { responseSecret.fill(0); controller.abort(); throw error; }
      },
    };
  } catch (error) { controller.abort(); throw error; }
}
