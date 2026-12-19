import { writeSync } from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { AssistantMessageEventStream, Model, Provider, StreamOptions } from "@earendil-works/pi-ai/compat";
import type { ProviderReport, UpstreamCause } from "pi-tee-core";
import { matchesTinfoilDispatch, type Stage } from "./live-pi-routes.js";
export type { Stage };

type Event = Record<string, any>;
export function toolFollowUp(events: Event[]) {
  const executions = events.filter(e => e.type === "tool_execution_end");
  const completed = executions[0];
  if (executions.length !== 1 || completed?.toolName !== "synthetic_echo" || completed.isError !== false) return false;
  const last = events.findLastIndex(e => e.type === "message_end" && e.message?.role === "assistant");
  if (last <= events.indexOf(completed)) return false;
  const final = events[last]!.message;
  const text = final.content?.filter((p: Event) => p.type === "text");
  return final.stopReason === "stop" && text?.length === 1 && text[0].text === "PI_TEE_TOOL_OK";
}

const statuses = ["2xx", "3xx", "4xx", "5xx"];
const stops = ["stop", "length", "toolUse", "aborted"];
const errors = ["TEE_POLICY_ROUTE_REJECTED", "TEE_REQUEST_FAILED",
  "TEE_REQUEST_REJECTED", "TEE_RESPONSE_REJECTED", "TEE_PUBLIC_SESSION_REJECTED", "TEE_MODEL_UNAVAILABLE",
  "TEE_PUBLIC_BUILD_DEPLOYMENT_UNAVAILABLE", "TEE_TLS_KEY_REJECTED", "TEE_API_KEY_REQUIRED", "TEE_BODY_TOO_LARGE"];
const allowed = (list: string[], value: unknown) => list.find(item => item === value) ?? "unknown";
const statusClass = (status?: number) => status && Number.isInteger(status) ? allowed(statuses, Math.floor(status / 100) + "xx") : "unknown";
const httpError = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 400 && value <= 599;

function causeStatus(cause?: UpstreamCause) {
  const status = cause?.status;
  if (!cause || typeof cause !== "object" || Array.isArray(cause) || !httpError(status) ||
      !Object.hasOwn(cause, "status") || !Object.hasOwn(cause, "class")) return "unknown";
  const consistent = status === 429 ? cause.class === "rate-limited" : status >= 500 ? cause.class === "upstream unavailable"
    : cause.class === "evidence unavailable" || cause.class === "request refused";
  return consistent ? status : "unknown";
}

function terminal(message: Event) {
  return message.stopReason === "error" ? allowed(errors, message.errorMessage) : allowed(stops, message.stopReason);
}

type Integration = { provider: Provider<"openai-completions">; getReport?(): ProviderReport };

export function registerTinfoilProbe(pi: ExtensionAPI, integration: Integration) {
  const probe = observeTinfoil(integration, record => writeSync(3, JSON.stringify(record) + "\n"),
    { provider: "tinfoil", model: process.env.PI_TEE_LIVE_MODEL, stage: process.env.PI_TEE_LIVE_STAGE });
  pi.registerProvider(probe.provider);
  pi.on("tool_execution_start", probe.toolStart);
  pi.on("tool_execution_end", probe.toolEnd);
  pi.on("after_provider_response", probe.headers);
}

// The pinned provider clears its previous decisions synchronously on entry.
// A missing reset or overlapping invocation makes the shared report ambiguous.
export function observeTinfoil(integration: Integration,
  emit: (record: Event) => void, pin: { provider: string; model?: string; stage?: string }) {
  let serial = 0, active = false, ambiguous = false;
  let tool: { id: string; phase: "requested" | "running" | "complete" } | undefined;
  let responseHook: { dispatch: number; headers: object } | undefined;
  const expectedArgs = (args: unknown) => !!args && typeof args === "object" && Object.keys(args).length === 1 &&
    "value" in args && Object.hasOwn(args, "value") && args.value === "pi-tee-π";
  function matchesTool(event: Event) {
    return !active && serial === 1 && event.toolName === "synthetic_echo" && event.toolCallId === tool?.id &&
      event.parentToolCallId === undefined;
  }
  function toolStart(event: Event) {
    if (tool?.phase === "requested" && matchesTool(event) && expectedArgs(event.args)) tool.phase = "running";
    else ambiguous = true;
  }
  function toolEnd(event: Event) {
    const content = event.result?.content;
    if (tool?.phase === "running" && matchesTool(event) && event.isError === false &&
        Array.isArray(content) && content.length === 1 && content[0]?.type === "text" && content[0].text === "echo:pi-tee-π")
      tool.phase = "complete";
    else ambiguous = true;
  }
  function headers(event: Event) {
    // Pi forwards the same header object while awaiting onResponse. Never
    // associate a late hook with whichever invocation happened to start last.
    const dispatch = responseHook && event.headers === responseHook.headers ? responseHook.dispatch : 0;
    emit({ type: "live_response_headers", dispatch, ok: event.status === 200 });
  }
  type Stream = (model: Model<"openai-completions">, context: Parameters<typeof integration.provider.streamSimple>[1],
    options?: StreamOptions) => AssistantMessageEventStream;
  const wrap = (run: Stream): Stream => (model, context, options) => {
    const dispatch = ++serial;
    // Both stream entry points share this budget. Payload hooks run too late:
    // even --no-tools can produce a Pi follow-up for an unsolicited call.
    const modelMatch = !!pin.model && provider.id === pin.provider && model.provider === pin.provider && model.id === pin.model &&
      provider.getModels().filter(item => item.provider === pin.provider && item.id === pin.model).length === 1;
    const followUp = dispatch === 2 && pin.stage === "tools" && tool?.phase === "complete";
    if (!modelMatch || !["completion", "tools", "reasoning", "cancel"].includes(pin.stage ?? "") ||
        ambiguous || active || (dispatch !== 1 && !followUp)) {
      ambiguous = true;
      emit({ dispatch, phase: "blocked", modelMatch });
      throw new Error("Live stage dispatch rejected");
    }
    active = true;
    let reset = false;
    function snapshot(report?: ProviderReport) {
      const decisions = reset && !ambiguous ? (report ?? integration.getReport?.())?.routeDecisions : undefined;
      if (decisions?.length !== 1) return { pick: "unknown" };
      const d = decisions[0]!;
      if (d.picked === false) return { pick: "none" };
      const s = d.security;
      if (d.picked !== true || d.accepted !== true || s?.cpuVerified !== true || d.route !== s.route) return { pick: "mismatch" };
      return { pick: "picked", route: allowed(["tinfoil-direct", "tinfoil-gateway"], s.route),
        workerGeneration: allowed(["classic", "v3"], s.workerGeneration),
        code: s.code === 1 ? 1 : 0, host: s.host === 1 ? 1 : 0, gpu: s.gpu === 1 ? 1 : 0, egress: s.egress === 2 ? 2 : 0,
        gatewayDisclosed: s.observed.some(value => value.includes("unattested billing gateway")) };
    }
    emit({ dispatch, phase: "start", modelMatch });
    const stream = run(model, context, { ...options,
      onPayload(payload, target) {
        emit({ dispatch, phase: "request", ...snapshot() });
        return options?.onPayload?.(payload, target);
      },
      async onResponse(response, target) {
        emit({ dispatch, phase: "response", ...snapshot(), status: statusClass(response.status), ok: response.status === 200 });
        responseHook = { dispatch, headers: response.headers };
        try { await options?.onResponse?.(response, target); }
        finally { responseHook = undefined; }
      },
    });
    const initial = integration.getReport?.();
    reset = !!initial && initial.routeDecisions === undefined;
    const clear = initial?.upstream === undefined;
    void stream.result().then(message => {
      if (dispatch === 1 && pin.stage === "tools" && message.stopReason === "toolUse") {
        const calls = message.content.filter(part => part.type === "toolCall");
        const call = calls[0];
        if (calls.length === 1 && call?.name === "synthetic_echo" && typeof call.id === "string" && call.id && expectedArgs(call.arguments))
          tool = { id: call.id, phase: "requested" };
      }
      const report = reset && !ambiguous ? integration.getReport?.() : undefined;
      const causes = report?.upstream;
      const cause = Array.isArray(causes) && causes.length === 1 ? causes[0] : undefined;
      const decision = snapshot(report);
      const result = terminal(message);
      // Entry clears decisions, but an old cause can survive until the terminal.
      const currentFailure = clear && report?.provider === pin.provider &&
        (report.lastRequest === "failed" || report.lastRequest === "blocked") && report.reason === result &&
        errors.includes(result) && (decision.pick === "none" || decision.pick === "picked");
      emit({ dispatch, phase: "end", ...decision, terminal: result, upstream: statusClass(cause?.status),
        upstreamHttp: currentFailure ? causeStatus(cause) : "unknown" });
      active = false;
    });
    return stream;
  };
  const { provider } = integration;
  const guarded: Integration["provider"] = { ...provider, stream: wrap(provider.stream), streamSimple: wrap(provider.streamSimple) };
  return { provider: guarded, toolStart, toolEnd, headers };
}

type Flags = { timeout?: boolean; overflow?: boolean; truncated?: boolean; malformed?: boolean; childFailed?: boolean };

function orderedDispatch(metadata: Event[], i: number) {
  return ["start", "request", "response", "headers", "end"].every((phase, j) => {
    const record = metadata[5 * i + j];
    return record?.dispatch === i + 1 && (phase === "headers"
      ? record.type === "live_response_headers" && record.phase === undefined && record.ok === true
      : record.phase === phase && record.type === undefined);
  });
}

function completeDispatch(stage: Stage, metadata: Event[], i: number, result: string) {
  const expected = stage === "cancel" ? "aborted" : stage === "tools" && !i ? "toolUse" : "stop";
  const response = metadata[5 * i + 2];
  return orderedDispatch(metadata, i) && metadata[5 * i]?.modelMatch === true &&
    response?.ok === true && response.status === "2xx" && metadata[5 * i + 4]?.terminal === expected &&
    result === expected;
}

// Functional evidence says nothing about route qualification. The default
// extension and isolated candidate do not expose a pinned route report.
export function completeStage(stage: Stage, events: Event[], metadata: Event[]) {
  const assistants = events.filter(e => e.type === "message_end" && e.message?.role === "assistant");
  const budget = stage === "tools" ? 2 : 1;
  return assistants.length === budget && metadata.length === budget * 5 &&
    events.filter(e => e.type === "tool_execution_end").length === budget - 1 &&
    assistants.every((e, i) => completeDispatch(stage, metadata, i, terminal(e.message)));
}

// Re-project even the private metadata pipe. Neither assertions nor diagnostics
// may serialize rejected records, terminal messages, provider fields or IDs.
export function summarizeProbe(stage: Stage, route: "tinfoil-direct" | "tinfoil-gateway", generation: "v3" | "classic",
  events: Event[], metadata: Event[], flags: Flags) {
  const assistants = events.filter(e => e.type === "message_end" && e.message?.role === "assistant");
  const tools = events.filter(e => e.type === "tool_execution_end").length;
  const count = (phase: string) => metadata.filter(m => m.phase === phase).length;
  const starts = count("start"), requests = count("request"), responses = count("response");
  const headers = metadata.filter(m => m.type === "live_response_headers");
  const size = Math.min(4, Math.max(assistants.length, starts, ...metadata.map(m => Number.isInteger(m.dispatch) && m.dispatch <= 4 ? m.dispatch : 0)));
  const clean = !Object.values(flags).some(Boolean);
  const budget = stage === "tools" ? 2 : 1;
  let priorComplete = true;
  let verified = clean && completeStage(stage, events, metadata);
  const dispatches = Array.from({ length: size }, (_, i) => {
    const parts = metadata.filter(m => m.dispatch === i + 1);
    const picks = parts.filter(m => ["request", "response", "end"].includes(m.phase));
    const pick = parts[0]?.phase !== "start" || !picks.length || picks.some(m => m.pick === "unknown") ? "unknown"
      : picks.every(m => m.pick === "none") ? "none"
      : picks.every(m => m.pick === "picked" && matchesTinfoilDispatch(route, generation, m)) ? "verified" : "mismatch";
    const response = parts.find(m => m.phase === "response");
    const end = parts.find(m => m.phase === "end");
    const result = terminal(assistants[i]?.message ?? {});
    const modelMatch = parts[0]?.modelMatch === true;
    const complete = pick === "verified" && completeDispatch(stage, metadata, i, result);
    verified &&= complete;
    // A rejection can precede payload or response hooks. Only attribute a
    // status to a complete, unambiguous failure trace, never a successful turn.
    const failureTrace = pick === "none" ? parts.length === 2 :
      pick === "verified" && (parts.length === 3 && parts[1]?.phase === "request" || parts.length === 5 && orderedDispatch(metadata, i));
    const upstream = allowed(statuses, end?.upstream);
    const status = end?.upstreamHttp;
    const upstreamHttp = clean && priorComplete && modelMatch && failureTrace && i < budget &&
      assistants.length === i + 1 && tools === i &&
      metadata.length === 5 * i + parts.length && metadata[5 * i] === parts[0] && metadata.at(-1) === end &&
      errors.includes(result) && end?.terminal === result && httpError(status) && statusClass(status) === upstream
      ? status : "unknown";
    priorComplete &&= complete;
    return { modelMatch, pick, blocked: parts[0]?.phase === "blocked",
      requests: parts.filter(m => m.phase === "request").length, responses: parts.filter(m => m.phase === "response").length,
      terminal: result, providerTerminal: allowed([...stops, ...errors], end?.terminal),
      status: allowed(statuses, response?.status), upstream, upstreamHttp, wire: "unobserved" };
  });
  return { stage, route, generation, assistants: assistants.length, tools, starts, requests, responses, headers: headers.length, ends: count("end"),
    timeout: !!flags.timeout, overflow: !!flags.overflow, truncated: !!flags.truncated, malformed: !!flags.malformed,
    childFailed: !!flags.childFailed, dispatches, verified };
}
