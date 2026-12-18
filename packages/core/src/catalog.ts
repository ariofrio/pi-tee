import type { Model } from "@earendil-works/pi-ai/compat";
import { TeeError } from "./policy.js";

export function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function entries(value: unknown): Record<string, unknown>[] {
  const data = record(value).data;
  if (!Array.isArray(data) || data.length > 2000) throw new TeeError("TEE_CATALOG_INVALID");
  const ids = new Set<string>();
  return data.map((entry) => {
    const raw = record(entry);
    if (typeof raw.id !== "string" || !/^[A-Za-z0-9_./:@+-]{1,200}$/.test(raw.id) || ids.has(raw.id)) {
      throw new TeeError("TEE_CATALOG_INVALID");
    }
    ids.add(raw.id);
    return raw;
  });
}

export function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

export function price(value: unknown): number | undefined {
  if (typeof value !== "string" && typeof value !== "number") return undefined;
  const number = Number(value);
  return value !== "" && Number.isFinite(number) && number >= 0 ? number : undefined;
}

/** Open-weight chat templates name their thinking switch either way and ignore the
 * other; hosts that ignore Pi's effort level still honor this on/off switch. */
export function thinkingSwitch() {
  const enabled = { $var: "thinking.enabled" } as const;
  return { thinking: enabled, enable_thinking: enabled };
}

const EFFORTS = ["minimal", "low", "medium", "high", "xhigh", "max"] as const;
type Effort = typeof EFFORTS[number];
type NativeEffort = { kwarg: "reasoning_effort" | "thinking_effort"; levels: readonly Effort[]; canDisable: boolean; aliases?: readonly Effort[] };

/** Effort controls of open-weight chat templates, keyed by `templateFamily()`. Hosts
 * expose no template metadata, so these are read from the published templates; a
 * template that rejects or ignores other names cannot be probed safely. Models not
 * listed keep only the on/off switch. `aliases` are extra-high names the template
 * accepts without Pi offering them as separate levels. `canDisable` is false where the model always
 * thinks, so a switch would only stop the host from separating the reasoning or select
 * a mode the model's developer does not support. */
const NATIVE_EFFORT: Record<string, NativeEffort> = {
  "qwen3-8-27b": { kwarg: "reasoning_effort", levels: ["low", "medium", "xhigh"], canDisable: true },
  // Off uses the switch alone; non-off efforts conflict with enable_thinking=false.
  "qwen4-35b-a3b": { kwarg: "reasoning_effort", levels: ["low", "high", "xhigh"], canDisable: true },
  "glm-5-2": { kwarg: "reasoning_effort", levels: ["high", "max"], canDisable: true },
  "glm-5-3": { kwarg: "reasoning_effort", levels: ["low", "high", "max"], canDisable: false },
  "glm-5-3-flash": { kwarg: "reasoning_effort", levels: ["low", "high", "max"], canDisable: false },
  "kimi-k3": { kwarg: "thinking_effort", levels: ["low", "high", "max"], canDisable: true },
  "kimi-k3-1-pro": { kwarg: "thinking_effort", levels: ["low", "high", "max"], canDisable: false },
  // Its template reads no switch and defaults to "high"; "max" repeats "xhigh". Its "none"
  // effort still reasons, unseparated, in the answer.
  "inkling-2-small": { kwarg: "reasoning_effort", levels: ["minimal", "low", "medium", "high", "xhigh"], canDisable: false, aliases: ["max"] },
  "inkling-2-mini": { kwarg: "reasoning_effort", levels: ["minimal", "low", "medium", "high", "xhigh"], canDisable: false, aliases: ["max"] },
};

function templateFamily(id: string) {
  return (id.split("/").pop() ?? "").toLowerCase().replace(/-tee$/, "").replaceAll(".", "-");
}

/** Maps each Pi level to the template's level of the same name, else the next stronger
 * one, else its strongest. Pi offers xhigh and max only where the template names them. */
export function nativeEffortLevels(levels: readonly string[], off?: string): NonNullable<Model<"openai-completions">["thinkingLevelMap"]> {
  const map: NonNullable<Model<"openai-completions">["thinkingLevelMap"]> = off === undefined ? {} : { off };
  EFFORTS.forEach((level, rank) => {
    if (levels.includes(level)) map[level] = level;
    else if (level !== "xhigh" && level !== "max") {
      map[level] = levels.find(native => EFFORTS.indexOf(native as Effort) > rank) ?? levels.at(-1);
    }
  });
  return map;
}

// Top-level reasoning_effort is a different interface from chat_template_kwargs.
// A host may advertise fewer levels, or explicitly support disabling GLM.
const TOP_LEVEL_EFFORT = {
  "glm-5-3": { match: /^glm-5-3(?:-flash)?$/, levels: NATIVE_EFFORT["glm-5-3"]!.levels, disable: "advertised" },
  "deepseek-v4-1-flash": { match: /^deepseek-v4-1-flash(?:-\d{4})?$/, levels: ["low", "high", "max"], disable: "native" },
  "gpt-oss": { match: /^gpt-oss-\d+b$/, levels: ["low", "medium", "high"], disable: "never" },
} as const;
type TopLevelFamily = keyof typeof TOP_LEVEL_EFFORT;

export function topLevelTemplateFamily(id: string) {
  const name = templateFamily(id);
  return (Object.keys(TOP_LEVEL_EFFORT) as TopLevelFamily[]).find(key => TOP_LEVEL_EFFORT[key].match.test(name));
}

export function topLevelEffort(family: TopLevelFamily, supported?: readonly string[]) {
  const template = TOP_LEVEL_EFFORT[family];
  const levels = template.levels.filter(level => !supported || supported.includes(level));
  if (!levels.length) return undefined;
  const disable = supported ? supported.includes("none") && template.disable !== "never" : template.disable === "native";
  return nativeEffortLevels(levels, disable ? "none" : levels[0]);
}

/** Chat-template thinking controls for a reasoning model: its native effort where the
 * template is known, and an on/off switch where the template can disable thinking. */
export function chatTemplateThinking(id: string, declaredSwitch?: Record<string, { $var: "thinking.enabled" }>) {
  const native = Object.hasOwn(NATIVE_EFFORT, templateFamily(id)) ? NATIVE_EFFORT[templateFamily(id)] : undefined;
  if (!native) return { chatTemplateKwargs: declaredSwitch ?? thinkingSwitch() };
  return {
    chatTemplateKwargs: { ...(native.canDisable ? declaredSwitch ?? thinkingSwitch() : {}), [native.kwarg]: { $var: "thinking.effort" } as const },
    thinkingLevelMap: {
      ...nativeEffortLevels(native.levels, native.canDisable ? undefined : native.levels[0]),
      // Pi's full stream() API skips level clamping and would otherwise send these raw,
      // so an extra-high name the template neither defines nor accepts sends no effort.
      ...Object.fromEntries((["xhigh", "max"] as const)
        .filter(level => !native.levels.includes(level) && !native.aliases?.includes(level)).map(level => [level, null])),
    },
  };
}

export function catalogModel(options: {
  provider: string; baseUrl: string; id: string; name: unknown; contextWindow: unknown;
  maxTokens: unknown; reasoning: boolean; image: boolean;
  cost: { input?: number; output?: number; cacheRead?: number };
}): Model<"openai-completions"> {
  const contextWindow = Number(options.contextWindow);
  const suppliedMax = Number(options.maxTokens);
  if (!Number.isSafeInteger(contextWindow) || contextWindow < 128 || contextWindow > 10_000_000) {
    throw new TeeError("TEE_CATALOG_INVALID");
  }
  const maxTokens = Number.isSafeInteger(suppliedMax) && suppliedMax > 0
    ? Math.min(suppliedMax, contextWindow) : Math.min(32768, Math.max(1, Math.floor(contextWindow / 8)));
  const name = (typeof options.name === "string" ? options.name : options.id).replace(/[\u0000-\u001f\u007f-\u009f]/g, "").slice(0, 200);
  const pricingKnown = options.cost.input !== undefined && options.cost.output !== undefined;
  return {
    id: options.id, name: pricingKnown ? name : `${name} (pricing unavailable)`, provider: options.provider,
    api: "openai-completions", baseUrl: options.baseUrl, contextWindow, maxTokens,
    reasoning: options.reasoning, input: options.image ? ["text", "image"] : ["text"],
    cost: { input: options.cost.input ?? 0, output: options.cost.output ?? 0, cacheRead: options.cost.cacheRead ?? 0, cacheWrite: 0 },
    compat: {
      supportsStore: false, supportsDeveloperRole: false, supportsUsageInStreaming: true,
      supportsReasoningEffort: false, supportsFinishReason: true, supportsOpenAIGrammarTools: false,
      sendSessionAffinityHeaders: false, supportsStrictMode: false, maxTokensField: "max_tokens",
    },
  };
}
