import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext, type Model } from "@earendil-works/pi-ai/compat";
import { createTeeProvider, TeeError, upstreamFailure, type ProviderReport, type RouteSecurity } from "pi-tee-core";
import { completeStage, observeTinfoil, summarizeProbe, toolFollowUp, type Stage } from "../scripts/live-pi-probe.js";
import { qualificationGeneration, selectedStage } from "../scripts/live-pi-routes.js";

const sentinel = "TEE_SECRET_SENTINEL";
const model: Model<"openai-completions"> = { id: sentinel, name: sentinel, provider: "test", api: "openai-completions",
  baseUrl: "https://test.invalid/v1", reasoning: false, input: ["text"], contextWindow: 8192, maxTokens: 512,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
const security: RouteSecurity = { route: "tinfoil-direct", provider: "Tinfoil", cpuVerified: true, workerGeneration: "v3",
  code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: [sentinel] };
const context = normalizeContext({ messages: [{ role: "user", content: sentinel, timestamp: 1 }] });

type Event = Record<string, any>;
const summary = (metadata: Event[], events: Event[], flags = {}, stage: Stage = "completion") =>
  summarizeProbe(stage, "tinfoil-direct", "v3", events, metadata, flags);

async function nativeFixture(modes: string[], onSend: () => void) {
  let index = 0;
  const integration = createTeeProvider({ id: "test", name: "Test", baseUrl: model.baseUrl, apiKeyEnv: "TEST_KEY",
    policy: "public-builds,egress=metadata", assumptions: [], openSdkTransport: async () => { throw Error(); },
    parseCatalog: () => [model], catalogFetch: async () => Response.json({}),
    routes: [{ id: security.route, potential: security, openSession: async () => {
      const mode = modes[index++];
      if (mode === "quota") throw upstreamFailure("TEE_ATTESTATION_REJECTED", 429, "evidence");
      if (mode === "reject") throw new TeeError("TEE_ATTESTATION_REJECTED", sentinel);
      return { security, transport: { fetch: async () => {
        onSend();
        if (mode === "network") throw Error(sentinel);
        if (mode === "rejected" || mode === "server") throw upstreamFailure("TEE_RESPONSE_REJECTED", mode === "rejected" ? 412 : 599);
        if (mode === "refused" || mode === "auth") return new Response(sentinel, {
          status: mode === "auth" ? 401 : 403, headers: { "x-private": sentinel },
        });
        const tool = index < modes.length;
        const delta = tool ? { tool_calls: [{ index: 0, id: sentinel, type: "function", function: { name: "synthetic_echo", arguments: JSON.stringify({ value: "pi-tee-π" }) } }] }
          : { content: sentinel };
        const choice = { index: 0, delta, finish_reason: tool ? "tool_calls" : "stop" };
        return new Response("data: " + JSON.stringify({ id: sentinel, choices: [choice] }) + "\n\ndata: [DONE]\n\n",
          { headers: { "content-type": "text/event-stream", "x-private": sentinel } });
      } } };
    } }],
  });
  await integration.initializeCatalog();
  return integration;
}

const exercise = (...modes: string[]) => exerciseWithReport(report => report, ...modes);
async function exerciseWithReport(project: (report: ProviderReport) => ProviderReport, ...modes: string[]) {
  let sends = 0;
  const events: Event[] = [], metadata: Event[] = [];
  const integration = await nativeFixture(modes, () => sends++);
  const probe = observeTinfoil(modes.includes("stale") ? { provider: integration.provider, getReport: () => ({
    ...integration.getReport(), routeDecisions: [{ route: security.route, security, accepted: true, picked: true, reason: sentinel, trusts: [], gaps: [] }],
  }) } : { provider: integration.provider, getReport: () => project(integration.getReport()) },
    record => metadata.push(record), { provider: model.provider, model: model.id, stage: modes.length > 1 ? "tools" : "completion" });
  for (const [index, mode] of modes.entries()) {
    const controller = new AbortController();
    const message = await probe.provider.streamSimple(model, context, { apiKey: "synthetic", signal: controller.signal,
      onPayload: () => mode === "invalid" ? { model: null } : undefined,
      onResponse: ({ status, headers }) => {
        probe.headers({ status, headers: mode === "stale-hook" ? { ...headers } : headers });
        if (mode === "cancel") controller.abort();
      },
    }).result();
    events.push({ type: "message_end", message });
    if (index + 1 < modes.length) {
      const execution = { toolName: "synthetic_echo", toolCallId: sentinel, args: { value: "pi-tee-π" }, isError: false,
        result: { content: [{ type: "text", text: "echo:pi-tee-π" }] } };
      probe.toolStart(execution);
      probe.toolEnd(execution);
      events.push({ type: "tool_execution_end", ...execution, result: sentinel });
    }
  }
  assert.equal(JSON.stringify(metadata).includes(sentinel), false);
  return { sends, metadata, events };
}

test("native provider observation distinguishes picks, hooks and responses without claiming sends", async () => {
  for (const [mode, sends, hooks, pick, upstream] of [
    ["reject", 0, 0, "none", "unknown"], ["invalid", 0, 1, "verified", "unknown"],
    ["network", 1, 1, "verified", "unknown"], ["refused", 1, 1, "verified", "4xx"],
    ["cancel", 1, 1, "verified", "unknown"], ["success", 1, 1, "verified", "unknown"],
  ] as const) {
    const run = await exercise(mode);
    const receipt = summary(run.metadata, run.events, {}, mode === "cancel" ? "cancel" : "completion");
    assert.equal(run.sends, sends, mode);
    assert.equal(receipt.requests, hooks, mode);
    assert.equal(receipt.responses, Number(mode === "cancel" || mode === "success"), mode);
    assert.equal(receipt.dispatches[0]?.pick, pick, mode);
    assert.equal(receipt.dispatches[0]?.upstream, upstream, mode);
    assert.equal(receipt.dispatches[0]?.wire, "unobserved");
    assert.equal(receipt.verified, mode === "cancel" || mode === "success", mode);
    assert.equal(JSON.stringify(receipt).includes(sentinel), false);
  }
});

test("only a current, single upstream HTTP error survives projection; failures are terminal", async () => {
  for (const [mode, status] of [["auth", 401], ["refused", 403], ["rejected", 412], ["quota", 429], ["server", 599]] as const) {
    const { sends, metadata, events } = await exercise(mode);
    const receipt = summary(metadata, events);
    assert.equal(sends, Number(mode !== "quota"));
    assert.equal(receipt.verified, false);
    assert.equal(receipt.dispatches[0]?.pick, mode === "quota" ? "none" : "verified");
    assert.equal(receipt.dispatches[0]?.upstream, status === 599 ? "5xx" : "4xx");
    assert.equal(metadata.at(-1)?.upstreamHttp, status);
    assert.equal(receipt.dispatches[0]?.upstreamHttp, status);
    assert.equal(JSON.stringify(receipt).includes(sentinel), false);
  }
  const follow = await exercise("success", "rejected");
  assert.equal(follow.sends, 2);
  assert.deepEqual(summary(follow.metadata, follow.events, {}, "tools").dispatches.map(d => d.upstreamHttp), ["unknown", 412]);
});

test("stale, ambiguous or malformed causes cannot supply a numeric status", async () => {
  const cause = { status: 403, class: "request refused" } as const;
  const malformed = [[], [cause, cause], { 0: cause, length: 1 }, [null], [{}], [{ class: sentinel, status: 403 }],
    [{ class: "connection failed", status: 403 }], ...[399, 600, 412.5, Infinity, NaN, -1, 91234567, "401", sentinel,
      { status: 403 }].map(status => [{ ...cause, status }])];
  for (const upstream of malformed) {
    const run = await exerciseWithReport(r => r.lastRequest === "failed" ? { ...r, upstream: upstream as ProviderReport["upstream"] } : r, "refused");
    assert.equal(run.metadata.at(-1)?.upstreamHttp, "unknown");
    assert.equal(summary(run.metadata, run.events).dispatches[0]?.upstreamHttp, "unknown");
    assert.equal(JSON.stringify(run.metadata).includes("91234567"), false);
  }
  for (const [mode, project] of [
    ["refused", r => ({ ...r, upstream: [cause] })],
    ["refused", r => ({ ...r, reason: "TEE_POLICY_ROUTE_REJECTED" })],
    ["refused", r => ({ ...r, lastRequest: "sdk-accepted" })],
    ["refused", r => ({ ...r, provider: sentinel })],
    ["success", r => r.routeDecisions ? { ...r, upstream: [cause] } : r],
  ] as [string, (r: ProviderReport) => ProviderReport][]) {
    const run = await exerciseWithReport(project, mode);
    assert.equal(run.metadata.at(-1)?.upstreamHttp, "unknown");
    assert.equal(summary(run.metadata, run.events).dispatches[0]?.upstreamHttp, "unknown");
  }
});

test("private metadata cannot substitute a different status class, dispatch, terminal or success", async () => {
  const { metadata, events } = await exercise("refused");
  const end = metadata.at(-1)!;
  const forged = (change: Event) => [...metadata.slice(0, -1), { ...end, ...change }];
  for (const records of [[...metadata, end], [...metadata].reverse(), forged({ upstream: "5xx" }),
    [metadata[0]!, { ...end, dispatch: 2 }, ...metadata.slice(1)],
    forged({ dispatch: 2 }), forged({ terminal: "TEE_POLICY_ROUTE_REJECTED" }), forged({ pick: "none" }),
    ...[200, 399, 500, 600, 429.5, Infinity, NaN, "403", sentinel, 91234567, [401]].map(upstreamHttp => forged({ upstreamHttp }))]) {
    const receipt = summary(records, events);
    assert.equal(receipt.verified, false);
    assert.ok(receipt.dispatches.every(d => d.upstreamHttp === "unknown"));
    assert.equal(/TEE_SECRET_SENTINEL|91234567/.test(JSON.stringify(receipt)), false);
  }
  assert.equal(summary(metadata, events, { truncated: true }).dispatches[0]?.upstreamHttp, "unknown");
  assert.equal(summary(metadata, [...events, { type: "tool_execution_end" }]).dispatches[0]?.upstreamHttp, "unknown");
  const tools = await exercise("success", "rejected");
  const stale = tools.metadata.map(m => m.dispatch === 1 && m.phase === "end" ? { ...m, terminal: "stop" } : m);
  assert.equal(summary(stale, tools.events, {}, "tools").dispatches[1]?.upstreamHttp, "unknown");
  const ok = await exercise("success");
  const spoof = summary(ok.metadata.map(m => m.phase === "end" ? { ...m, upstream: "4xx", upstreamHttp: 401 } : m), ok.events);
  assert.equal(spoof.verified, true);
  assert.equal(spoof.dispatches[0]?.upstreamHttp, "unknown");
});

test("unreset reports and error text imitating a successful terminal cannot certify a dispatch", async () => {
  const stale = await exercise("stale");
  const ambiguous = summary(stale.metadata, stale.events);
  assert.equal(ambiguous.dispatches[0]?.pick, "unknown");
  assert.equal(ambiguous.verified, false);
  const replaced = await exercise("stale-hook");
  assert.equal(summary(replaced.metadata, replaced.events).verified, false);
  const good = await exercise("success");
  const forged = [{ type: "message_end", message: { role: "assistant", stopReason: "error", errorMessage: "stop" } }];
  assert.equal(summary(good.metadata, forged).verified, false);
});

test("both stream entry points share the pin, invocation budget and overlap rejection", async () => {
  for (const stage of ["completion", "reasoning", "cancel", "tools"] as const) {
    for (const mode of ["overlap", "no-execution", "early-execution", "wrong-provider", "wrong-model", "failed", "duplicate", "bad-args", "wrong-id", "wrong-result"]) {
      let entries = 0;
      const integration = await nativeFixture(["success", "success"], () => {});
      const provider = integration.provider;
      const metadata: Event[] = [];
      const probe = observeTinfoil({ ...integration, provider: { ...provider,
        stream: (...args) => { entries++; return provider.stream(...args); },
        streamSimple: (...args) => { entries++; return provider.streamSimple(...args); },
      } }, m => metadata.push(m), { provider: model.provider, model: model.id, stage });
      const execution = { toolName: "synthetic_echo", toolCallId: mode === "wrong-id" ? "other" : sentinel,
        args: { value: "pi-tee-π", ...(mode === "bad-args" ? { extra: true } : {}) }, isError: mode === "failed",
        result: { content: [{ type: "text", text: mode === "wrong-result" ? sentinel : "echo:pi-tee-π" }] } };
      const execute = () => { probe.toolStart(execution); probe.toolEnd(execution); };
      const first = probe.provider.stream(model, context, { apiKey: "synthetic" }).result();
      if (mode === "early-execution") execute();
      if (mode !== "overlap") await first;
      if (!["overlap", "early-execution", "no-execution"].includes(mode)) execute();
      const target = mode === "wrong-provider" ? { ...model, provider: "other" } : mode === "wrong-model" ? { ...model, id: "other" } : model;
      if (mode === "duplicate") probe.toolStart(execution);
      assert.throws(() => probe.provider.streamSimple(target, context), /dispatch rejected/, mode);
      await first;
      assert.throws(() => probe.provider.stream(model, context), /dispatch rejected/);
      assert.equal(entries, 1);
      assert.equal(metadata.at(-1)?.phase, "blocked");
      assert.equal(JSON.stringify(metadata).includes(sentinel), false);
    }
  }
});

test("functional evidence requires exact, ordered observations but no route or generation claim", async () => {
  const { events, metadata } = await exercise("success", "success");
  const records: Event[] = metadata.map(m => ({ ...m, pick: "unknown" }));
  assert.ok(completeStage("tools", events, records));
  assert.equal(summary(records, events, {}, "tools").verified, false);
  for (const part of records) {
    assert.equal(completeStage("tools", events, records.filter(m => m !== part)), false);
    assert.equal(completeStage("tools", events, [...records, part]), false);
  }
  for (const change of [{ phase: "blocked" }, { modelMatch: false }, { dispatch: 2 }])
    assert.equal(completeStage("tools", events, [{ ...records[0], ...change }, ...records.slice(1)]), false);
  assert.equal(completeStage("tools", events, [...records].reverse()), false);
  assert.equal(completeStage("tools", events, records.map(m => m.phase === "response" ? { ...m, ok: false } : m)), false);
  assert.equal(completeStage("tools", events, records.map(m => m.type ? { ...m, dispatch: 0 } : m)), false);
  assert.equal(completeStage("completion", events, records), false);
});

test("failed follow-up never inherits the prior pick or implies no send", async () => {
  const run = await exercise("success", "reject");
  const receipt = summary(run.metadata, run.events, {}, "tools");
  const complete = await exercise("success", "success");
  assert.equal(summary(complete.metadata, complete.events, {}, "tools").verified, true);
  assert.deepEqual(receipt.dispatches.map(d => d.pick), ["verified", "none"]);
  assert.equal(receipt.assistants, 2);
  assert.equal(receipt.tools, 1);
  assert.equal(receipt.verified, false);
  assert.equal(receipt.dispatches[1]?.terminal, "TEE_POLICY_ROUTE_REJECTED");
  const lost = summary(run.metadata.slice(0, -1), run.events, {}, "tools");
  assert.equal(lost.dispatches[1]?.pick, "unknown");
  assert.equal(lost.verified, false);
});

test("incomplete, malformed, duplicate and substituted metadata fail closed without leaking diagnostics", async () => {
  const { metadata, events } = await exercise("success");
  for (const flags of [{ timeout: true }, { truncated: true }, { malformed: true }, { overflow: true }, { childFailed: true }])
    assert.equal(summary(metadata, events, flags).verified, false);
  for (const record of metadata) {
    assert.equal(summary(metadata.filter(m => m !== record), events).verified, false);
    assert.equal(summary([...metadata, record], events).verified, false);
  }
  for (const change of [{ dispatch: 2 }, { route: "tinfoil-gateway" }, { workerGeneration: "classic" }, { host: 2 },
    { gpu: 3 }, { code: 3 }, { egress: 3 }, { gatewayDisclosed: true }, { ok: false }]) {
    assert.equal(summary(metadata.map(m => m.phase === "response" ? { ...m, ...change } : m), events).verified, false);
  }
  const hostile = metadata.map(m => ({ ...m, terminal: sentinel, workerGeneration: sentinel, route: sentinel, status: sentinel, upstream: sentinel }));
  const receipt = summary(hostile, [{ type: "message_end", message: { role: "assistant", stopReason: "error", errorMessage: sentinel } }]);
  assert.equal(receipt.verified, false);
  assert.equal(JSON.stringify(receipt).includes(sentinel), false);
});

test("the actual two-turn probe checks generation, order, levels and disclosure on both routes", async () => {
  const { events, metadata } = await exercise("success", "success");
  for (const route of ["tinfoil-direct", "tinfoil-gateway"] as const) {
    const reports = metadata.map(m => m.pick ? { ...m, route, gatewayDisclosed: route === "tinfoil-gateway" } : m);
    const valid = (records: Event[], pin: "classic" | "v3" = "v3") => summarizeProbe("tools", route, pin, events, records, {}).verified;
    assert.ok(valid(reports));
    for (const dispatch of [undefined, 1, 2, 3]) {
      assert.equal(valid(reports.map(m => m.type === "live_response_headers" ? { ...m, dispatch } : m)), false);
    }
    const stale = reports.find(m => m.type === "live_response_headers");
    assert.equal(valid(reports.map(m => m.type === "live_response_headers" ? stale! : m)), false);
    const classic = reports.map(m => ({ ...m, workerGeneration: "classic", observed: ["v3"] }));
    assert.ok(valid(classic, "classic"));
    assert.ok(!valid(classic) && !valid(reports, "classic"));
    for (const dispatch of [1, 2]) {
      for (const change of [{ workerGeneration: "classic" }, { workerGeneration: undefined }, { code: 3 }, { host: 2 }, { gpu: 2 },
        { egress: 3 }, { route: "tinfoil-router" }, { gatewayDisclosed: route === "tinfoil-direct" }, { dispatch: 3 - dispatch }])
        assert.equal(valid(reports.map(m => m.dispatch === dispatch && m.phase === "response" ? { ...m, ...change } : m)), false);
    }
  }
});

test("only a final reply after successful execution can satisfy the tool follow-up marker", () => {
  const marker = "PI_TEE_TOOL_OK";
  const assistant = (stopReason: string, ...texts: string[]) => ({ type: "message_end", message: { role: "assistant",
    stopReason, content: texts.map(text => ({ type: "text", text })) } });
  const first = assistant("toolUse", marker);
  const execution = { type: "tool_execution_end", toolName: "synthetic_echo", isError: false };
  const final = assistant("stop", marker);
  assert.ok(toolFollowUp([assistant("toolUse"), execution, final]));
  for (const wrong of [assistant("stop", "wrong"), assistant("stop"), assistant("stop", marker, "extra"), assistant("length", marker)])
    assert.equal(toolFollowUp([first, execution, wrong]), false);
  for (const bad of [[first, final, execution], [first, execution], [first, { ...execution, isError: true }, final],
    [first, execution, execution, final], [first, { ...execution, toolName: sentinel }, final]])
    assert.equal(toolFollowUp(bad), false);
});

test("continuation selects exactly one stage and retains the pin and policy", () => {
  const flags = ["--public-builds", "--gateway", "--v3"];
  assert.equal(selectedStage(flags), undefined);
  for (const stage of ["completion", "tools", "reasoning", "cancel"]) {
    const args = [...flags, "--" + stage + "-only"];
    assert.equal(selectedStage(args), stage);
    assert.equal(qualificationGeneration("tinfoil", args, { PI_TEE_POLICY: "public-builds,egress=metadata" }), "v3");
    assert.throws(() => qualificationGeneration("tinfoil", args, {}));
    assert.throws(() => selectedStage([...args, "--cancel-stream"]));
  }
});
