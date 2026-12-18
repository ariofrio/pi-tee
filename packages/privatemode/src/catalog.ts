import {
  catalogModel, entries, record, strings, topLevelEffort, topLevelTemplateFamily,
} from "pi-tee-core";
import { PRIVATEMODE_BASE_URL } from "./wire.js";

// Only for startup before Pi supplies a credential. Never merge into live discovery.
export const SHIPPED_CATALOG = {
  data: [
    { id: "glm-5.3", tasks: ["generate", "tool_calling"] },
    { id: "glm-5.3-flash", tasks: ["generate", "tool_calling", "vision"] },
    { id: "gpt-oss-120b", tasks: ["generate", "tool_calling"] },
  ],
};
/** Bootstrap IDs for existing library consumers, not a routing allowlist. */
export const PRIVATEMODE_MODELS = SHIPPED_CATALOG.data.map(({ id }) => id);

// The API lists served names separately, with no alias target. Classify only
// template families, never rewrite the ID or infer a second dispatch target.
const CONTEXT_BY_TEMPLATE = {
  "deepseek-v4-1-flash": 1048576,
  "glm-5-3": 1048576,
  "gpt-oss": 131072,
};

function advertisedEfforts(raw: Record<string, unknown>) {
  const effort = record(raw.capabilities).effort;
  if (effort === undefined) return undefined;
  const flags = record(effort);
  if (flags.supported !== true) return [];
  return Object.keys(flags).filter(level => record(flags[level]).supported === true);
}

export function privatemodeCatalog(value: unknown) {
  return entries(value).flatMap(raw => {
    const tasks = strings(raw.tasks);
    if (!tasks.includes("generate") || !tasks.includes("tool_calling")) return [];
    const id = raw.id as string;
    const family = topLevelTemplateFamily(id);
    const efforts = family && topLevelEffort(family, advertisedEfforts(raw));
    const model = catalogModel({
      provider: "privatemode",
      baseUrl: PRIVATEMODE_BASE_URL,
      id,
      name: id,
      contextWindow: raw.context_length ?? raw.context_window ?? raw.max_context_length ??
        raw.max_model_len ?? (family ? CONTEXT_BY_TEMPLATE[family] : 8192),
      maxTokens: raw.max_output_length ?? raw.max_output_tokens ?? raw.max_completion_tokens ?? raw.max_tokens,
      reasoning: !!efforts,
      image: tasks.includes("vision"),
      cost: {},
    });
    model.compat = {
      ...model.compat,
      maxTokensField: "max_completion_tokens",
      supportsReasoningEffort: !!efforts,
    };
    if (efforts) model.thinkingLevelMap = efforts;
    return [model];
  });
}
