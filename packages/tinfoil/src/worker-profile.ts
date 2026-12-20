import { readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isMainThread } from "node:worker_threads";
import { canAppraise, EligibilityFailure, evidencePlan, TeeError, type SecurityPolicy } from "pi-tee-core";
import { V3_PROFILE_MODELS } from "./wasm-artifacts.js";

// Only classic workers have a per-model publisher. The v3 catalog projection
// comes from the same profiles embedded in the verifier, not a second policy.
export const INFERENCE_REPO = "tinfoilsh/inference";
export const CLASSIC_MODELS = Object.freeze({
  "gemma4-31b": "tinfoilsh/confidential-gemma4-31b",
  "deepseek-v4-1-flash": "tinfoilsh/confidential-deepseek-v4-1-flash",
  "glm-5-3": "tinfoilsh/confidential-glm5-3-nvfp4",
});
// Both worker helpers require the complete hosted release and handling profile.
// Device count and section binding come from that same authenticated guest.
export const WORKER_PROOFS = Object.freeze(["publicClosure", "metadataOnly", "deviceCommitment"] as const);
export const WORKER_CHECKS = evidencePlan({
  anchor: "worker", required: WORKER_PROOFS, optional: ["servingInventory"], devices: "appraised",
});
// Complete applicable gateway suites only (docs/evidence/tinfoil/2026-12-19-v3-gateway.md).
// Receipt hashes identify the qualification evidence, never deployed builds.
export const V3_GATEWAY_QUALIFICATION = Object.freeze({
  node: "26.15.0", platform: "linux", arch: "x64", pi: "1.0.4",
  dispatchCli: Object.freeze(["dist/cli.js", "dist/bundle/cli.js"]),
  policy: "public-builds,egress=metadata", verifier: "local", appraisal: "per-request", requiresLocalGpuAppraisal: true,
  checks: WORKER_CHECKS,
  fullSuites: Object.freeze({
    "inkling-2-small": "f47547f33e99b1cea5db9ea25838520f60d4d2ae9f306fb68223b532cf4163fc",
    "kimi-k3-1-pro": "a9a2aef15d25d09886285aeaae952788177f041bf6f69bc0b94b285a41d4beec",
    "gpt-oss-safeguard-120b": "033661325fa6188bfe9d8b431df4a0ea8f81ab50c06ed85310b0a7d8c0ea581d",
    "llama3-3-70b": "6997aa84319b10ce3b01ec81567dabd45634dc3a91d6421432b58ec26483ed80",
  }),
});

// The locked installation and local execution (including argv and loader
// hooks) are trusted. Resolve the peer independently of cwd and CLI symlinks.
function peerRoot(name: string) {
  const entry = realpathSync(fileURLToPath(import.meta.resolve(name)));
  const root = dirname(dirname(entry));
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  if (pkg.name !== name || pkg.version !== V3_GATEWAY_QUALIFICATION.pi || entry !== join(root, "dist/index.js"))
    throw new TeeError("TEE_V3_QUALIFICATION_PENDING");
  return root;
}

const PI_AGENT = "@earendil-works/pi-coding-agent";

function installedPi() {
  const root = peerRoot(PI_AGENT);
  if (peerRoot("@earendil-works/pi-ai") !== join(dirname(root), "pi-ai"))
    throw new TeeError("TEE_V3_QUALIFICATION_PENDING");
  return root;
}

// The harness spawns the unbundled CLI with process.execPath. Compare
// against the literal installed target, never a redirected target's realpath.
export function qualifiedV3Child(path: string) {
  try { return realpathSync(path) === join(installedPi(), "dist/cli.js"); }
  catch { return false; }
}

// Only the actual CLI entry from this installation may serve. A wrapper
// importing Pi is not that entry, regardless of how it registers a provider.
function qualifiedPi(dispatch: boolean) {
  try {
    const root = installedPi();
    if (!dispatch) return true;
    const entry = process.argv[1];
    // In Node's eval/print modes argv[1] can be data rather than an entry.
    if (!isMainThread || "_eval" in process || !entry || !isAbsolute(entry)) return false;
    const main = realpathSync(entry);
    return V3_GATEWAY_QUALIFICATION.dispatchCli.some(file => main === join(root, file));
  } catch { return false; }
}

function blockedGate(model: unknown, dispatch: boolean) {
  if (!v3Model(model)) return "profile";
  if (!Object.hasOwn(V3_GATEWAY_QUALIFICATION.fullSuites, model)) return "suite";
  if (process.release.name !== "node" || process.versions.bun || process.versions.electron || process.versions.deno ||
      process.platform !== V3_GATEWAY_QUALIFICATION.platform || process.arch !== V3_GATEWAY_QUALIFICATION.arch ||
      process.versions.node !== V3_GATEWAY_QUALIFICATION.node || process.version !== "v" + V3_GATEWAY_QUALIFICATION.node ||
      !qualifiedPi(dispatch)) return "runtime";
}

export function qualifiedV3Gateway(model: unknown, dispatch = false) {
  return blockedGate(model, dispatch) === undefined;
}

export function requireV3Dispatch(model: string) {
  if (!qualifiedV3Gateway(model, true)) throw new TeeError("TEE_V3_QUALIFICATION_PENDING");
}

export function requireV3Gateway(model: string, policy: SecurityPolicy, dispatch = false) {
  const gate = blockedGate(model, dispatch);
  if (gate) throw new EligibilityFailure(gate);
  if (policy.verifier !== V3_GATEWAY_QUALIFICATION.verifier || policy.gpu === "unchecked" ||
      !canAppraise(WORKER_CHECKS, policy)) throw new EligibilityFailure("mode");
}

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
