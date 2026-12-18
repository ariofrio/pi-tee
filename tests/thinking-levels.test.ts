import assert from "node:assert/strict";
import { test } from "node:test";
import { getSupportedThinkingLevels, normalizeContext, openAICompletionsApi, type Model } from "@earendil-works/pi-ai/compat";
import { createRatedTestProvider } from "./rated-provider.js";
import { parseChutesCatalog } from "../packages/chutes/src/catalog.js";
import { parseNearCatalog } from "../packages/nearai/src/catalog.js";
import { parseTinfoilCatalog } from "../packages/tinfoil/src/catalog.js";
import { privatemodeCatalog, SHIPPED_CATALOG } from "../packages/privatemode/src/catalog.js";

type Level = "off" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max";

function completion() {
  return new Response('data: {"id":"fixture","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
    { headers: { "content-type": "text/event-stream" } });
}

/** The reasoning fields Pi serializes for a level, observed at the fetch seam. */
async function sent(model: Model<"openai-completions">, level: Level, api: "simple" | "full" = "simple") {
  let body: Record<string, unknown> = {};
  const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
  const options = {
    apiKey: "fixture-key",
    fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
      body = await new Request(input, init).json() as Record<string, unknown>;
      return completion();
    },
  };
  if (api === "full") await openAICompletionsApi().stream(model, context, { ...options, ...(level === "off" ? {} : { reasoningEffort: level }) }).result();
  else await openAICompletionsApi().streamSimple(model, context, { ...options, ...(level === "off" ? {} : { reasoning: level }) }).result();
  return { kwargs: body.chat_template_kwargs, effort: body.reasoning_effort };
}

const chutes = (id: string) => parseChutesCatalog({ data: [{ id, chute_id: "08901219-159f-55a7-87cf-9d0d02744668", confidential_compute: true,
  context_length: 8192, max_output_length: 1024, supported_features: ["tools", "reasoning"] }] })[0]!;
const near = (id: string) => parseNearCatalog({ data: [{ id, context_length: 8192, supported_features: ["tools", "reasoning"] }] })[0]!;
const tinfoil = (id: string, reasoning_params?: unknown) => parseTinfoilCatalog({ data: [{ id, type: "chat", tool_calling: true,
  endpoints: ["/v1/chat/completions"], context_window: 8192, reasoning: true, reasoning_params }] })[0]!;
const on = { thinking: true, enable_thinking: true };
const off = { thinking: false, enable_thinking: false };

test("Pi's thinking level selects each known template's own effort, inside chat_template_kwargs", async () => {
  const cases: [Model<"openai-completions">, Partial<Record<Level, unknown>>][] = [
    [chutes("Qwen/Qwen3.8-27B-TEE"), { off, low: { ...on, reasoning_effort: "low" }, medium: { ...on, reasoning_effort: "medium" }, high: { ...on, reasoning_effort: "xhigh" } }],
    [near("Qwen/Qwen3.8-27B"), { high: { ...on, reasoning_effort: "xhigh" } }],
    [chutes("Qwen/Qwen4-35B-A3B-TEE"), { off, minimal: { ...on, reasoning_effort: "low" }, low: { ...on, reasoning_effort: "low" }, medium: { ...on, reasoning_effort: "high" }, high: { ...on, reasoning_effort: "high" }, xhigh: { ...on, reasoning_effort: "xhigh" } }],
    [chutes("moonshotai/Kimi-K3-TEE"), { off, low: { ...on, thinking_effort: "low" }, medium: { ...on, thinking_effort: "high" }, high: { ...on, thinking_effort: "high" }, max: { ...on, thinking_effort: "max" } }],
    [tinfoil("kimi-k3"), { off, high: { ...on, thinking_effort: "high" } }],
    [tinfoil("kimi-k3-1-pro"), { off: { thinking_effort: "low" }, low: { thinking_effort: "low" }, medium: { thinking_effort: "high" }, high: { thinking_effort: "high" }, max: { thinking_effort: "max" } }],
    [chutes("moonshotai/Kimi-K3.1-Pro-TEE"), { off: { thinking_effort: "low" }, high: { thinking_effort: "high" } }],
    [near("z-ai/glm-5.3-flash"), { off: { reasoning_effort: "low" }, low: { reasoning_effort: "low" }, medium: { reasoning_effort: "high" }, high: { reasoning_effort: "high" }, max: { reasoning_effort: "max" } }],
    [chutes("zai-org/GLM-5.2-TEE"), { low: { ...on, reasoning_effort: "high" }, high: { ...on, reasoning_effort: "high" }, max: { ...on, reasoning_effort: "max" } }],
  ];
  for (const [model, expected] of cases) {
    for (const [level, kwargs] of Object.entries(expected)) {
      assert.deepEqual(await sent(model, level as Level), { kwargs, effort: undefined }, `${model.id} ${level}`);
    }
  }
});

test("Pi offers only the extra-high levels a known template names", () => {
  assert.deepEqual(getSupportedThinkingLevels(chutes("Qwen/Qwen3.8-27B-TEE")), ["off", "minimal", "low", "medium", "high", "xhigh"]);
  assert.deepEqual(getSupportedThinkingLevels(chutes("Qwen/Qwen4-35B-A3B-TEE")), ["off", "minimal", "low", "medium", "high", "xhigh"]);
  assert.deepEqual(getSupportedThinkingLevels(chutes("moonshotai/Kimi-K3-TEE")), ["off", "minimal", "low", "medium", "high", "max"]);
  assert.deepEqual(getSupportedThinkingLevels(tinfoil("kimi-k3-1-pro")), ["off", "minimal", "low", "medium", "high", "max"]);
  assert.deepEqual(getSupportedThinkingLevels(chutes("Qwen/Qwen3.6-27B-TEE")), ["off", "minimal", "low", "medium", "high"]);
});

test("Pi's full API never sends an extra-high effort a known template does not name", async () => {
  const cases: [Model<"openai-completions">, "xhigh" | "max", unknown][] = [
    [chutes("Qwen/Qwen4-35B-A3B-TEE"), "max", on],
    [chutes("Qwen/Qwen3.8-27B-TEE"), "max", on],
    [chutes("moonshotai/Kimi-K3-TEE"), "xhigh", on],
    [tinfoil("kimi-k3-1-pro"), "xhigh", undefined],
  ];
  for (const [model, level, kwargs] of cases) {
    assert.deepEqual(await sent(model, level, "full"), { kwargs, effort: undefined }, `${model.id} ${level}`);
  }
  assert.deepEqual(await sent(chutes("Qwen/Qwen4-35B-A3B-TEE"), "xhigh", "full"), { kwargs: { ...on, reasoning_effort: "xhigh" }, effort: undefined });
  // Inkling's templates accept max as an alias of xhigh, so the full API still sends it.
  const inklingSmall = tinfoil("inkling-2-small", { effort_map: { high: "max", low: "low", medium: "high" },
    params: { "/v1/chat/completions": { enable: { chat_template_kwargs: { reasoning_effort: "$EFFORT" } } } } });
  for (const model of [chutes("thinkingmachines/Inkling-2-Mini-TEE"), chutes("thinkingmachines/Inkling-2-Small-TEE"), inklingSmall]) {
    assert.deepEqual(await sent(model, "max", "full"), { kwargs: { reasoning_effort: "max" }, effort: undefined }, `${model.id} max`);
    assert.ok(!getSupportedThinkingLevels(model).includes("max"), model.id);
  }
});

test("Unknown and on/off-only reasoning models keep only the thinking switch", async () => {
  for (const model of [chutes("Qwen/Qwen3.6-27B-TEE"), chutes("vendor/Unknown-TEE"), near("vendor/kimi-k3-preview"), tinfoil("kimi-k3-2-pro"), tinfoil("unknown-chat")]) {
    assert.deepEqual(await sent(model, "high"), { kwargs: on, effort: undefined }, model.id);
    assert.deepEqual(await sent(model, "off"), { kwargs: off, effort: undefined }, model.id);
  }
});

test("GLM-5.3 always thinks, so Tinfoil sends its weakest effort for off instead of a switch", async () => {
  const glm = tinfoil("glm-5-3", { effort_map: { high: "max", low: "low", medium: "high" },
    params: { "/v1/chat/completions": { enable: { chat_template_kwargs: { reasoning_effort: "$EFFORT" } } } } });
  assert.deepEqual(await sent(glm, "high"), { kwargs: { reasoning_effort: "high" }, effort: undefined });
  assert.deepEqual(await sent(glm, "max"), { kwargs: { reasoning_effort: "max" }, effort: undefined });
  assert.deepEqual(await sent(glm, "off"), { kwargs: { reasoning_effort: "low" }, effort: undefined });
});

test("Tinfoil's effort map names the template's efforts; Pi's levels select them by name", async () => {
  const ds = tinfoil("deepseek-v4-1-flash", { effort_map: { high: "xhigh", low: "low", medium: "high" },
    params: { "/v1/chat/completions": { enable: { chat_template_kwargs: { reasoning_effort: "$EFFORT", thinking: true } } } } });
  assert.deepEqual(getSupportedThinkingLevels(ds), ["off", "minimal", "low", "medium", "high", "xhigh"]);
  const efforts = Object.fromEntries(await Promise.all((["low", "medium", "high", "xhigh"] as const).map(async l => [l, await sent(ds, l)])));
  assert.deepEqual(efforts, {
    low: { kwargs: { reasoning_effort: "low", thinking: true }, effort: undefined },
    medium: { kwargs: { reasoning_effort: "high", thinking: true }, effort: undefined },
    high: { kwargs: { reasoning_effort: "high", thinking: true }, effort: undefined },
    xhigh: { kwargs: { reasoning_effort: "xhigh", thinking: true }, effort: undefined },
  });
  assert.deepEqual(await sent(ds, "off"), { kwargs: { thinking: false }, effort: undefined });
});

test("Inkling 2 Small and Mini take their template's own effort names, and off selects the weakest effort", async () => {
  // Tinfoil's catalog entry on 2026-11-20: effort only, no switch, mapped to stronger efforts.
  const inkling = tinfoil("inkling-2-small", { effort_map: { high: "max", low: "low", medium: "high" },
    params: { "/v1/chat/completions": { enable: { chat_template_kwargs: { reasoning_effort: "$EFFORT" } } } } });
  assert.deepEqual(getSupportedThinkingLevels(inkling), ["off", "minimal", "low", "medium", "high", "xhigh"]);
  const efforts = Object.fromEntries(await Promise.all((["off", "minimal", "low", "medium", "high", "xhigh"] as const).map(async l => [l, await sent(inkling, l)])));
  assert.deepEqual(efforts, Object.fromEntries(Object.entries({ off: "minimal", minimal: "minimal", low: "low", medium: "medium", high: "high", xhigh: "xhigh" })
    .map(([level, effort]) => [level, { kwargs: { reasoning_effort: effort }, effort: undefined }])));
  assert.deepEqual(await sent(near("thinkingmachines/Inkling-2-Small"), "high"), { kwargs: { reasoning_effort: "high" }, effort: undefined });
  // Mini's template differs from Small's only in generation markers.
  const mini = chutes("thinkingmachines/Inkling-2-Mini-TEE");
  assert.deepEqual(getSupportedThinkingLevels(mini), ["off", "minimal", "low", "medium", "high", "xhigh"]);
  for (const [level, effort] of Object.entries({ off: "minimal", low: "low", medium: "medium", high: "high", xhigh: "xhigh" })) {
    assert.deepEqual(await sent(mini, level as Level), { kwargs: { reasoning_effort: effort }, effort: undefined }, `mini ${level}`);
  }
});

test("Privatemode GLM effort follows the template's own names; off selects its weakest effort", async () => {
  const glm = privatemodeCatalog(SHIPPED_CATALOG).find(m => m.id === "glm-5.3")!;
  const efforts = Object.fromEntries(await Promise.all((["off", "low", "medium", "high", "max"] as const).map(async l => [l, (await sent(glm, l)).effort])));
  assert.deepEqual(efforts, { off: "low", low: "low", medium: "high", high: "high", max: "max" });
});

test("Privatemode uses only known top-level template efforts, including dated checkpoints", async () => {
  const chat = (id: string, effort?: unknown) => privatemodeCatalog({ data: [
    { id, tasks: ["generate", "tool_calling"], capabilities: { effort } },
  ] })[0]!;
  const supported = { supported: true };
  const advertised = { ...supported, none: supported, low: supported, high: supported, max: supported };
  for (const model of [chat("deepseek-v4.1-flash-0101"), chat("deepseek-v4.1-flash", advertised),
    chat("glm-5.3-flash", advertised)]) {
    assert.deepEqual(getSupportedThinkingLevels(model), ["off", "minimal", "low", "medium", "high", "max"]);
    for (const [level, effort] of Object.entries({ off: "none", minimal: "low", low: "low", medium: "high", high: "high", max: "max" })) {
      assert.deepEqual(await sent(model, level as Level), { kwargs: undefined, effort }, model.id);
    }
  }
  const gpt = chat("example/gpt-oss-20b");
  assert.deepEqual(await sent(gpt, "off"), { kwargs: undefined, effort: "low" });
  assert.equal((await sent(gpt, "medium")).effort, "medium");
  for (const model of [chat("deepseek-v4.1-flash-other", advertised), chat("future", advertised),
    chat("deepseek-v4.1-flash", { supported: false })]) {
    assert.deepEqual(getSupportedThinkingLevels(model), ["off"]);
    assert.deepEqual(await sent(model, "high", "full"), { kwargs: undefined, effort: undefined });
  }
});

test("Privatemode clamps the final top-level effort without exposing unsupported picker levels", async () => {
  const tasks = ["generate", "tool_calling"];
  const low = { supported: true };
  const data = [
    { id: "glm-5.3", tasks, capabilities: { effort: { supported: true, low } } },
    { id: "deepseek-v4.1-flash-0101", tasks },
    { id: "future", tasks },
  ];
  const sent: unknown[] = [];
  const integration = createRatedTestProvider({
    id: "privatemode", name: "Privatemode", baseUrl: "https://fixture.example/v1", apiKeyEnv: "FIXTURE_KEY",
    policy: "trust-provider-and-host", assumptions: [], clampTopLevelEffort: true,
    parseCatalog: privatemodeCatalog, catalogFetch: async () => Response.json({ data }),
    openSdkTransport: async () => ({ fetch: async (input, init) => {
      const body = await new Request(input, init).json() as Record<string, unknown>;
      sent.push(body.reasoning_effort);
      return completion();
    } }),
  });
  await integration.initializeCatalog();
  const [glm, deepseek, unknown] = integration.provider.getModels();
  const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
  const options = { apiKey: "fixture-key" };
  assert.deepEqual(getSupportedThinkingLevels(glm!), ["off", "minimal", "low", "medium", "high"]);
  for (const level of ["xhigh", "max"] as const) {
    await integration.provider.streamSimple(glm!, context, { ...options, reasoning: level }).result();
    await integration.provider.stream(glm!, context, { ...options, reasoningEffort: level }).result();
  }
  await integration.provider.stream(deepseek!, context, { ...options, reasoningEffort: "xhigh" }).result();
  await integration.provider.streamSimple(deepseek!, context, options).result();
  const inject = (body: unknown) => ({ ...body as object, reasoning_effort: "max" });
  await integration.provider.streamSimple(glm!, context, { ...options, onPayload: inject }).result();
  await integration.provider.stream(unknown!, context, { ...options, onPayload: inject }).result();
  assert.deepEqual(sent, ["low", "low", "low", "low", "max", "none", "low", undefined]);
});

test("Chutes DeepSeek-V4-Flash-0731 receives its serving profile's effort as a top-level field", async () => {
  const ds = chutes("deepseek-ai/DeepSeek-V4-Flash-0731-TEE");
  assert.deepEqual(getSupportedThinkingLevels(ds), ["off", "minimal", "low", "medium", "high"]);
  const efforts = Object.fromEntries(await Promise.all((["off", "low", "medium", "high"] as const).map(async l => [l, await sent(ds, l)])));
  assert.deepEqual(efforts, {
    off: { kwargs: undefined, effort: "none" }, low: { kwargs: undefined, effort: "high" },
    medium: { kwargs: undefined, effort: "high" }, high: { kwargs: undefined, effort: "max" },
  });
  for (const model of [near("deepseek-ai/DeepSeek-V4-Flash-0731"), chutes("deepseek-ai/DeepSeek-V4-Flash-TEE")]) {
    assert.deepEqual(await sent(model, "high"), { kwargs: on, effort: undefined }, model.id);
  }
});
