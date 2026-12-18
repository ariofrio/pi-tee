import { createHash, randomUUID } from "node:crypto";
import { readBoundedBody, TeeError } from "pi-tee-core";

/**
 * NEAR's inference proxy sends dstack's `Attest` output as `dstack_attestation`
 * on CPU TEEs other than Intel TDX (nearai/inference-proxy 5576ad5), with an
 * empty `intel_quote` and event log. Admitted here: dstack's legacy SCALE
 * envelope (`LegacyVersionedAttestation::V0`, Dstack-TEE/dstack 5f9c377
 * dstack-attest/src/attestation.rs) carrying an AMD SEV-SNP report, no
 * certificate chain and no runtime events. Everything else is rejected.
 */
const reject = (): never => { throw new TeeError("TEE_CPU_POLICY_REJECTED"); };
const MAX_ATTESTATION_BYTES = 64 * 1024;
const SNP_QUOTE = 3;
const sha256 = (...parts: (string | Uint8Array)[]) => { const hash = createHash("sha256"); for (const part of parts) hash.update(part); return hash.digest(); };

export interface DstackSnpAttestation { report: Uint8Array; mrConfig: string; reportData: Uint8Array }

export function decodeDstackSnpAttestation(encoded: string): DstackSnpAttestation {
  if (typeof encoded !== "string" || encoded.length === 0 || encoded.length > MAX_ATTESTATION_BYTES * 2 || !/^(?:[0-9a-f]{2})+$/.test(encoded)) reject();
  const bytes = Buffer.from(encoded, "hex");
  let offset = 0;
  const take = (length: number) => {
    if (!Number.isSafeInteger(length) || length < 0 || offset + length > bytes.length) reject();
    return bytes.subarray(offset, offset += length);
  };
  // SCALE compact integers in their canonical (shortest) form; the big-integer mode never fits here.
  const compact = () => {
    const first = take(1)[0]!;
    switch (first & 3) {
      case 0: return first >> 2;
      case 1: { const value = (first | take(1)[0]! << 8) >> 2; if (value < 1 << 6) reject(); return value; }
      case 2: { const value = (first | take(3).readUIntLE(0, 3) << 8) >>> 2; if (value < 1 << 14) reject(); return value; }
      default: return reject();
    }
  };
  const vec = () => take(compact());
  // ignoreBOM keeps a leading byte-order mark, so the document stays the exact bytes HOST_DATA hashes.
  const text = () => { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(vec()); } catch { return reject(); } };
  if (take(1)[0] !== 0 || take(1)[0] !== SNP_QUOTE) reject();
  const report = vec();
  if (report.length !== 0x4a0 || compact() !== 0) reject();
  const mrConfig = text();
  if (compact() !== 0) reject();
  const reportData = take(64);
  text();
  if (offset !== bytes.length) reject();
  return { report: new Uint8Array(report), mrConfig, reportData: new Uint8Array(reportData) };
}

// dstack-types KeyProviderKind (Dstack-TEE/dstack 5f9c377 dstack-types/src/lib.rs L771-L781).
const KEY_PROVIDERS = new Set(["none", "kms", "local", "tpm", "sev-snp", "tdx-seal"]);
const MR_CONFIG_FIELDS = new Set(["app_epoch", "app_id", "compose_hash", "gpu_policy_hash", "init_script_hashes", "instance_id", "key_provider", "key_provider_id", "version"]);
const isHex = (value: unknown, bytes?: number) => typeof value === "string" && /^(?:[0-9a-f]{2})*$/.test(value) && (bytes === undefined || value.length === bytes * 2);

export interface MrConfig { composeHash: string; keyProvider: string; keyProviderId: string | undefined; appId: string | undefined; instanceId: string | undefined }

/**
 * dstack's MrConfigV3 (dstack-types/src/mr_config.rs), accepted only in the
 * canonical form dstack writes, so this parse and the guest's agree.
 */
export function parseMrConfig(document: string): MrConfig {
  let value: any;
  try { value = JSON.parse(document); } catch { return reject(); }
  if (!value || typeof value !== "object" || Array.isArray(value)) reject();
  const keys = Object.keys(value);
  const canonical = JSON.stringify(Object.fromEntries(keys.sort().map(key => [key, value[key]])));
  if (canonical !== document || !keys.every(key => MR_CONFIG_FIELDS.has(key)) || value.version !== 3 || !isHex(value.compose_hash, 32) ||
      !KEY_PROVIDERS.has(value.key_provider) ||
      !["app_id", "gpu_policy_hash", "instance_id", "key_provider_id"].every(key => value[key] === undefined || isHex(value[key])) ||
      (value.app_epoch !== undefined && !(Number.isSafeInteger(value.app_epoch) && value.app_epoch >= 0 && value.app_epoch <= 0xffffffff)) ||
      (value.init_script_hashes !== undefined && !(Array.isArray(value.init_script_hashes) && value.init_script_hashes.every((hash: unknown) => isHex(hash, 32))))) reject();
  return { composeHash: value.compose_hash, keyProvider: value.key_provider, keyProviderId: value.key_provider_id, appId: value.app_id, instanceId: value.instance_id };
}

/** SEV-SNP HOST_DATA for a dstack launch configuration: SHA-256("dstack-mr-config-v3:" || 0 || document). */
export function mrConfigHostData(document: string): string {
  return sha256("dstack-mr-config-v3:", new Uint8Array([0]), document).toString("hex");
}

const RUNTIME_EVENT = 0x08000001;
/** The SDK's measurement replay sees one event carrying the HOST_DATA-bound compose hash. */
function composeEvent(composeHash: string) {
  const type = Buffer.alloc(4);
  type.writeUInt32LE(RUNTIME_EVENT);
  const digest = createHash("sha384").update(Buffer.concat([type, Buffer.from(":compose-hash:"), Buffer.from(composeHash, "hex")])).digest();
  return { event: { imr: 3, event_type: RUNTIME_EVENT, digest: digest.toString("hex"), event: "compose-hash", event_payload: composeHash },
    rtMr3: createHash("sha384").update(Buffer.concat([Buffer.alloc(48), digest])).digest() };
}

export interface AdmittedSnpEvidence extends DstackSnpAttestation {
  hostData: string; config: MrConfig; mrConfigId: Uint8Array; rtMr3: Uint8Array;
}

function tcbInfo(attestation: Record<string, any>) {
  const info = attestation.info;
  if (!info || typeof info !== "object") return reject();
  let tcb = info.tcb_info;
  if (typeof tcb === "string") { try { tcb = JSON.parse(tcb); } catch { return reject(); } }
  if (!tcb || typeof tcb !== "object" || typeof tcb.app_compose !== "string") reject();
  return tcb as Record<string, unknown>;
}

/**
 * Reads a report as the SDK's response.text() and JSON.parse do (a leading BOM
 * dropped), except that bytes that are not UTF-8, which the SDK would replace,
 * and text that is not JSON are rejected. Anything forwarded is therefore read
 * the same way here and in the SDK.
 */
export function parseReport(bytes: Uint8Array): any {
  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { return reject(); }
}

/**
 * Admits SEV-SNP evidence for one route. The SDK appraises Intel quotes and
 * event logs; for a `dstack_attestation`, this replaces them with a handle the
 * route's CPU verifier resolves, and one compose-hash event the authenticated
 * launch configuration must reproduce. Other attestations pass unchanged.
 */
export class NearSnpEvidence {
  private readonly byEncoding = new Map<string, string>();
  private readonly byHandle = new Map<string, AdmittedSnpEvidence>();

  get(handle: string): AdmittedSnpEvidence | undefined { return this.byHandle.get(handle); }

  admit<T>(attestation: T): T {
    if (!attestation || typeof attestation !== "object" || !Object.hasOwn(attestation, "dstack_attestation")) return attestation;
    const wire = attestation as Record<string, any>;
    const tcb = tcbInfo(wire);
    // dstack_attestation replaces, never accompanies, TDX evidence.
    if (wire.intel_quote !== "" || !Array.isArray(wire.event_log) || wire.event_log.length !== 0 ||
        ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"].some(key => tcb[key] !== undefined && tcb[key] !== null) ||
        (tcb.event_log !== undefined && !(Array.isArray(tcb.event_log) && tcb.event_log.length === 0))) reject();
    const encoded = wire.dstack_attestation;
    let handle = this.byEncoding.get(encoded);
    const appComposeHash = sha256(tcb.app_compose as string).toString("hex");
    if (handle === undefined) {
      const decoded = decodeDstackSnpAttestation(encoded);
      const config = parseMrConfig(decoded.mrConfig);
      const mrConfigId = new Uint8Array(48);
      mrConfigId[0] = 1;
      mrConfigId.set(Buffer.from(config.composeHash, "hex"), 1);
      const { rtMr3 } = composeEvent(config.composeHash);
      handle = `dstack-snp:${randomUUID()}`;
      this.byEncoding.set(encoded, handle);
      this.byHandle.set(handle, { ...decoded, hostData: mrConfigHostData(decoded.mrConfig), config, mrConfigId, rtMr3 });
    }
    const admitted = this.byHandle.get(handle)!;
    // One encoding names one deployment; its compose must be the one each copy presents.
    if (admitted.config.composeHash !== appComposeHash) reject();
    const { dstack_attestation: _, ...rest } = wire;
    return { ...rest, intel_quote: handle, event_log: [composeEvent(admitted.config.composeHash).event] } as T;
  }

  /**
   * The gateway CVM is appraised only as Intel TDX. The SDK's schema would drop a
   * `dstack_attestation` beside its quote, so such a report is rejected before it.
   */
  async requireIntelGateway(response: Response, signal: AbortSignal): Promise<Response> {
    if (!response.ok) return response;
    const bytes = await readBoundedBody(response.body, 16 * 1024 * 1024, signal);
    const body = parseReport(bytes);
    if (body && typeof body === "object" && [body, body.gateway_attestation].some(item => item && typeof item === "object" && Object.hasOwn(item, "dstack_attestation"))) reject();
    return new Response(bytes, { status: response.status, statusText: response.statusText, headers: response.headers });
  }

  /** Admits a direct report's serving attestation and every attestation it lists. */
  async admitResponse(response: Response, signal: AbortSignal): Promise<Response> {
    if (!response.ok) return response;
    const bytes = await readBoundedBody(response.body, 16 * 1024 * 1024, signal);
    const init = { status: response.status, statusText: response.statusText, headers: response.headers };
    const body = parseReport(bytes);
    const listed = Array.isArray(body?.all_attestations) ? body.all_attestations : [];
    if (![body, ...listed].some(item => item && typeof item === "object" && Object.hasOwn(item, "dstack_attestation"))) return new Response(bytes, init);
    const admitted = { ...this.admit(body), ...(Array.isArray(body.all_attestations) ? { all_attestations: listed.map((item: unknown) => this.admit(item)) } : {}) };
    return new Response(JSON.stringify(admitted), init);
  }
}
