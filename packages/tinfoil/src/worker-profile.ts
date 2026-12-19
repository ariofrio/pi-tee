import { V3_PROFILE_MODELS } from "./wasm-artifacts.js";

// Only classic workers have a per-model publisher. The v3 catalog projection
// comes from the same profiles embedded in the verifier, not a second policy.
export const INFERENCE_REPO = "tinfoilsh/inference";
export const CLASSIC_MODELS = Object.freeze({
  "gemma4-31b": "tinfoilsh/confidential-gemma4-31b",
  "deepseek-v4-1-flash": "tinfoilsh/confidential-deepseek-v4-1-flash",
  "glm-5-3": "tinfoilsh/confidential-glm5-3-nvfp4",
});
export const V3_DISPATCH_ENABLED = false;
export const WORKER_MODELS = Object.freeze([...new Set([...V3_PROFILE_MODELS, ...Object.keys(CLASSIC_MODELS)])]);

export function classicRepo(id: string, gateway = false): string | undefined {
  if (!Object.hasOwn(CLASSIC_MODELS, id) || (gateway && id === "gemma4-31b")) return undefined;
  return CLASSIC_MODELS[id as keyof typeof CLASSIC_MODELS];
}

export const WORKER_HOST = /^(?=[a-z0-9-]{1,63}\.)[a-z0-9]+(?:-[a-z0-9]+)*-inf[0-9]+(?:-(?:throughput|tinfoil-sh))?(?:-[0-9]+)?\.tinfoil\.containers\.tinfoil\.dev$/;

export function v3Model(id: unknown): id is string {
  return typeof id === "string" && /^[a-z0-9][a-z0-9-]{0,99}$/.test(id) && V3_PROFILE_MODELS.includes(id);
}

export function workerProject(entry: Record<string, unknown>, model: string, legacyRepo: string | undefined) {
  if (entry.repo === "") return v3Model(model) && entry.project === `tinfoil-inference/${model}`;
  return legacyRepo !== undefined && legacyRepo !== INFERENCE_REPO && entry.repo === legacyRepo && !entry.project;
}
