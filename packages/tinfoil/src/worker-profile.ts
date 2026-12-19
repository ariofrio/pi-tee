// The v3 publisher and model-configs/<id>[.throughput].json path are
// policy, never supplied by the discovery service. The three legacy
// workers retain their separate v2 publisher identities.
export const INFERENCE_REPO = "tinfoilsh/inference";
export const PUBLIC_MODELS = Object.freeze({
  "gemma4-31b": "tinfoilsh/confidential-gemma4-31b",
  "deepseek-v4-1-flash": "tinfoilsh/confidential-deepseek-v4-1-flash",
  "glm-5-3": "tinfoilsh/confidential-glm5-3-nvfp4",
  "deepseek-v4-1-flash-1214": INFERENCE_REPO,
  "gpt-oss-120b": INFERENCE_REPO,
  "gpt-oss-safeguard-120b": INFERENCE_REPO,
  "inkling-2-small": INFERENCE_REPO,
  "kimi-k3-1-pro": INFERENCE_REPO,
  "llama3-3-70b": INFERENCE_REPO,
});
export type PublicModel = keyof typeof PUBLIC_MODELS;
export const GATEWAY_MODELS = Object.freeze(Object.keys(PUBLIC_MODELS) as PublicModel[]);
export const WORKER_HOST = /^(?=[a-z0-9-]{1,63}\.)[a-z0-9]+(?:-[a-z0-9]+)*-inf[0-9]+(?:-(?:throughput|tinfoil-sh))?(?:-[0-9]+)?\.tinfoil\.containers\.tinfoil\.dev$/;

export function workerProject(entry: Record<string, unknown>, model: string, legacyRepo: string) {
  if (entry.repo === "") return Object.hasOwn(PUBLIC_MODELS, model) && entry.project === `tinfoil-inference/${model}`;
  return legacyRepo !== INFERENCE_REPO && entry.repo === legacyRepo && !entry.project;
}
