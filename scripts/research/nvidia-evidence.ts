import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readBoundedBody } from "../../packages/core/src/transport.js";
import { CERTIFICATE_CHAINS, GPU_POLICIES, gpuVersionsAllowed, REQUIRED_CLAIMS, requiredGpuMode } from "../../packages/core/src/gpu-appraisal.js";
import { parseHopperGpuMode } from "../../packages/core/src/gpu-mode.js";
import { NEAR_BASE_URL } from "../../packages/nearai/src/catalog.js";
import { NEAR_DIRECT_HOST, NEAR_ENDPOINT_REGISTRY } from "../../packages/nearai/src/discovery.js";
import { discoverTinfoilWorkers } from "../../packages/tinfoil/src/worker-discovery.js";

// Fresh, public GPU evidence for the live NVIDIA verifier check. Sources are
// untrusted: selection reads unauthenticated fields only to skip evidence the
// shared GPU policy could not admit. NVIDIA's verifier then authenticates the
// exact reports. No credentials or inference; no CPU or workload appraisal.

export type GpuEvidence = { arch: string; certificate: string; evidence: string; nonce: string };
export type GpuFixture = { source: string; host?: string; nonce: string; evidence: GpuEvidence[] };
export type GpuEvidenceSource = { name: string; fetch(signal: AbortSignal): Promise<GpuFixture> };

/** No source supplied usable evidence, so the verifier never ran. */
export class GpuEvidenceUnavailable extends Error {
  constructor(readonly attempts: { source: string; reason: string }[]) {
    super(`No fresh GPU evidence source was available (${attempts.map(({ source, reason }) => `${source}: ${reason}`).join("; ")})`);
    this.name = "GpuEvidenceUnavailable";
  }
}
class Unavailable extends Error {}

const MAX_GPUS = 8;
const challenge = () => randomBytes(32).toString("hex");

/** Copies one GPU's file-evidence fields; anything else is unusable. */
function gpuEvidence(value: any, arch: unknown, nonce: string): GpuEvidence {
  if (!value || typeof value !== "object" || typeof arch !== "string" || value.arch !== arch || value.nonce !== nonce ||
      typeof value.certificate !== "string" || !value.certificate || typeof value.evidence !== "string") throw new Unavailable();
  return { arch: value.arch, certificate: value.certificate, evidence: value.evidence, nonce };
}

/** Whether some GPU model in the shared policy could admit this many reports of this architecture, in their reported modes. */
function admissibleShape(evidence: GpuEvidence[]): boolean {
  const arch = evidence[0]?.arch;
  return evidence.length >= 1 && evidence.length <= MAX_GPUS && Object.entries(GPU_POLICIES).some(([hwmodel, policy]) => {
    const mode = requiredGpuMode(GPU_POLICIES, hwmodel, evidence.length);
    return policy.arch === arch && mode !== undefined && evidence.every(item => {
      try { return item.arch === arch && parseHopperGpuMode(item.evidence) === mode; } catch { return false; }
    });
  });
}

async function readJson(fetch: typeof globalThis.fetch, url: string, limit: number, signal: AbortSignal): Promise<any> {
  const response = await fetch(url, { signal, redirect: "error" });
  if (!response.ok) { void response.body?.cancel().catch(() => undefined); throw new Unavailable(); }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedBody(response.body, limit, signal)));
}

/** Tries hosts four at a time; the first admissible evidence wins. */
async function firstUsable(hosts: string[], signal: AbortSignal, attempt: (host: string, signal: AbortSignal) => Promise<GpuFixture>, timeout: number) {
  for (let offset = 0; offset < hosts.length; offset += 4) {
    signal.throwIfAborted();
    const attempts = await Promise.allSettled(hosts.slice(offset, offset + 4).map(host => attempt(host, AbortSignal.any([signal, AbortSignal.timeout(timeout)]))));
    signal.throwIfAborted();
    const usable = attempts.find(result => result.status === "fulfilled");
    if (usable) return usable.value;
  }
  return undefined;
}

/** One Hopper GPU in SPT from a public Tinfoil Gemma worker's fresh attestation. */
export function tinfoilGemmaSource(fetch: typeof globalThis.fetch = globalThis.fetch): GpuEvidenceSource {
  return {
    name: "tinfoil-gemma",
    async fetch(signal) {
      const candidates = await discoverTinfoilWorkers({ model: "gemma4-31b", repository: "tinfoilsh/confidential-gemma4-31b", signal, fetch });
      const found = await firstUsable(candidates.map(({ host }) => host), signal, async (host, attempt) => {
        const nonce = challenge();
        const envelope = await readJson(fetch, `https://${host}/.well-known/tinfoil-attestation?nonce=${nonce}`, 2 * 1024 * 1024, attempt);
        const devices = JSON.parse(Buffer.from(envelope.device_evidence, "base64").toString("utf8"));
        const item = devices.items?.[0];
        if (devices.items?.length !== 1 || item?.vendor !== "nvidia" || item?.kind !== "gpu" || item?.format !== "https://tinfoil.sh/format/nvidia-gpu-evidence/v1") throw new Unavailable();
        const evidence = [gpuEvidence(item.evidence, "HOPPER", nonce)];
        if (!admissibleShape(evidence)) throw new Unavailable();
        return { source: "tinfoil-gemma", host, nonce, evidence };
      }, 10000);
      if (!found) throw new Unavailable(`none of ${candidates.length} workers offered fresh evidence the GPU policy can admit`);
      return found;
    },
  };
}

function nearReports(report: any, nonce: string): GpuEvidence[] {
  if (report?.request_nonce !== nonce || typeof report.nvidia_payload !== "string" || report.nvidia_payload.length > 2 * 1024 * 1024) throw new Unavailable();
  const payload = JSON.parse(report.nvidia_payload);
  if (!payload || typeof payload !== "object" || Object.keys(payload).sort().join() !== "arch,evidence_list,nonce" || payload.nonce !== nonce ||
      !Array.isArray(payload.evidence_list) || payload.evidence_list.length > MAX_GPUS) throw new Unavailable();
  const evidence = payload.evidence_list.map((item: unknown) => {
    if (!item || typeof item !== "object" || Object.keys(item).sort().join() !== "arch,certificate,evidence,nonce") throw new Unavailable();
    return gpuEvidence(item, payload.arch, nonce);
  });
  if (!admissibleShape(evidence)) throw new Unavailable();
  return evidence;
}

/** The gateway can return several replicas. Each is an independent candidate, never part of a combined set. */
export function nearGatewaySource(fetch: typeof globalThis.fetch = globalThis.fetch): GpuEvidenceSource {
  return {
    name: "near-gateway",
    async fetch(signal) {
      let catalog: any;
      try { catalog = await readJson(fetch, `${NEAR_BASE_URL}/model/list?limit=100`, 2 * 1024 * 1024, signal); }
      catch { signal.throwIfAborted(); throw new Unavailable("model catalog unavailable"); }
      if (!Array.isArray(catalog?.models) || catalog.models.length > 100) throw new Unavailable("model catalog unavailable");
      const models = new Set<string>();
      for (const entry of catalog.models) {
        if (entry?.metadata?.providerType === "vllm" && entry.metadata.attestationSupported === true &&
            typeof entry.modelId === "string" && entry.modelId.length > 0 && entry.modelId.length <= 256) models.add(entry.modelId);
      }
      // Prefer a known Blackwell deployment while listed. Query one model at a
      // time: a single response can already contain dozens of GPU reports.
      const preferred = "deepseek-ai/DeepSeek-V4.1-Flash-1214";
      const candidates = models.delete(preferred) ? [preferred, ...models] : [...models];
      for (const model of candidates) {
        signal.throwIfAborted();
        const nonce = challenge();
        const query = new URLSearchParams({ model, provider: "near", nonce, signing_algo: "ed25519", include_tls_fingerprint: "false" });
        const attempt = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
        let response: any;
        try { response = await readJson(fetch, `${NEAR_BASE_URL}/attestation/report?${query}`, 4 * 1024 * 1024, attempt); }
        catch { signal.throwIfAborted(); continue; }
        if (!Array.isArray(response?.model_attestations)) continue;
        for (const report of response.model_attestations) {
          if (report?.model_name !== model) continue;
          try { return { source: "near-gateway", nonce, evidence: nearReports(report, nonce) }; }
          catch { /* Try another replica only before NVIDIA appraisal starts. */ }
        }
      }
      throw new Unavailable(`none of ${candidates.length} models offered fresh evidence the GPU policy can admit`);
    },
  };
}

/** A NEAR model CVM's GPUs from the credential-free direct attestation of an endpoint in NEAR's public registry. */
export function nearDirectSource(fetch: typeof globalThis.fetch = globalThis.fetch): GpuEvidenceSource {
  return {
    name: "near-direct",
    async fetch(signal) {
      let registry: any;
      try { registry = await readJson(fetch, NEAR_ENDPOINT_REGISTRY, 2 * 1024 * 1024, signal); } catch { signal.throwIfAborted(); throw new Unavailable("endpoint registry unavailable"); }
      if (!Array.isArray(registry?.endpoints)) throw new Unavailable("endpoint registry unavailable");
      const hosts = [...new Set<string>(registry.endpoints.map((entry: any) => entry?.domain).filter((domain: unknown) => typeof domain === "string" && NEAR_DIRECT_HOST.test(domain)))];
      if (hosts.length > 128) throw new Unavailable("oversized endpoint registry");
      const found = await firstUsable(hosts, signal, async (host, attempt) => {
        const nonce = challenge();
        const report = await readJson(fetch, `https://${host}/v1/attestation/report?nonce=${nonce}&signing_algo=ed25519&include_tls_fingerprint=true`, 4 * 1024 * 1024, attempt);
        return { source: "near-direct", host, nonce, evidence: nearReports(report, nonce) };
      }, 30000);
      if (!found) throw new Unavailable(`none of ${hosts.length} endpoints offered fresh evidence the GPU policy can admit`);
      return found;
    },
  };
}

/** The first source's evidence, in order. Each source gets its own time budget within `signal`. */
export async function freshGpuEvidence(sources: GpuEvidenceSource[], signal: AbortSignal): Promise<GpuFixture> {
  const attempts: { source: string; reason: string }[] = [];
  for (const source of sources) {
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(90000)]);
    try {
      deadline.throwIfAborted();
      const result = await source.fetch(deadline);
      deadline.throwIfAborted();
      return result;
    } catch (error) {
      const code = (error as { code?: unknown })?.code;
      const reason = error instanceof Unavailable && error.message ? error.message
        : typeof code === "string" && /^TEE_[A-Z_]+$/.test(code) ? code
        : deadline.aborted ? "timed out" : "unavailable";
      attempts.push({ source: source.name, reason });
      if (signal.aborted) break;
    }
  }
  throw new GpuEvidenceUnavailable(attempts);
}

// Repeating each mutation on all eight GPUs would multiply live collateral
// traffic. Probe one authenticated device, retaining the original GPU count
// for the mode check (an MPT report is never treated as a one-GPU CVM).
export function acceptedProbe(result: any, nonce: string, evidence: GpuEvidence, reference: { ueid: string; hwmodel: string }, count: number): boolean {
  try {
    assert.equal(result.result_code, 0); assert.equal(result.claims.length, 1);
    const c = result.claims[0];
    assert.equal(c.eat_nonce, nonce); assert.equal(c.hwmodel, reference.hwmodel); assert.equal(c.ueid, reference.ueid);
    assert.equal(c.measres, "success"); assert.equal(c.dbgstat, "disabled"); assert.equal(c.secboot, true);
    assert.equal(gpuVersionsAllowed(GPU_POLICIES, c.hwmodel, c["x-nvidia-gpu-driver-version"], c["x-nvidia-gpu-vbios-version"]), true);
    for (const name of REQUIRED_CLAIMS) assert.equal(c[name], true);
    for (const name of CERTIFICATE_CHAINS) {
      const chain = c[name];
      assert.equal(chain["x-nvidia-cert-status"], "valid"); assert.equal(chain["x-nvidia-cert-ocsp-status"], "good");
      assert.equal(chain["x-nvidia-cert-ocsp-response-valid"], true); assert.equal(chain["x-nvidia-cert-ocsp-nonce-matches"], true);
    }
    assert.equal(parseHopperGpuMode(evidence.evidence), requiredGpuMode(GPU_POLICIES, c.hwmodel, count));
    return true;
  } catch { return false; }
}

/** Change the signed mode field to a different mode. */
export function changedMode(evidence: GpuEvidence): GpuEvidence {
  const original = parseHopperGpuMode(evidence.evidence), bytes = Buffer.from(evidence.evidence, "base64");
  let offset = 37 + 8 + bytes.readUIntLE(42, 3) + 32;
  const end = offset + 2 + bytes.readUInt16LE(offset); offset += 2;
  while (offset < end) {
    const tag = bytes.readUInt16LE(offset), length = bytes.readUInt16LE(offset + 2); offset += 4;
    if (tag === 36) {
      bytes.fill(0, offset, offset + length); bytes[offset] = original === "mpt" ? 0 : 1;
      const changed = { ...evidence, evidence: bytes.toString("base64") };
      assert.notEqual(parseHopperGpuMode(changed.evidence), original);
      return changed;
    }
    offset += length;
  }
  throw Error("Missing signed GPU mode");
}
