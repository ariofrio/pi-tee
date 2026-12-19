import { TeeError } from "./policy.js";

// The reviewed v2 subset matches the hash-locked gpu-fields.patch. Keep
// unknown IDs closed even though upstream can retain them for future RIMs.
function typedField(id: number, kind: number, value: Buffer): boolean {
  switch (id) {
    case 3: return kind === 0x86 && value.length <= 16;
    case 6: return kind === 0x86 && value.length === 8;
    case 11: return kind === 0x82 && value.length === 1;
    case 12: return kind === 0x84 && value.length % 4 === 0;
    case 13: return kind === 0x83;
    case 20: return kind === 0x01 && value.length === 48;
    case 21: return kind === 0x85 && value.length === 1;
    // The SDK's sample transcript retains a packed 2.0 marker. This
    // optional compatibility field never selects the grammar or version.
    case 34: return kind === 0x86 && value.length === 2 && value.readUInt16LE() === 0x0200;
    case 36: return kind === 0x85 && value.length === 2;
    case 37: return kind === 0x87 && value.length === 2;
    case 4: case 14: case 15: case 16: case 17: case 18: case 19: case 33: case 35:
      return kind === 0x82;
    default: return false;
  }
}

const MAGIC = Buffer.from("NVDAOD");

// Field interpretation only. Callers must authenticate these exact bytes with
// NVIDIA's verifier before using the result for admission. NVIDIA nvtrust maps
// feature values 0/1/2 to SPT/MPT/PPCIe; the inspected C++ enum swaps 0 and 1.
// Python mapping: https://github.com/NVIDIA/nvtrust/blob/858ada9a17f58c482f578414ea2455498fa51e17/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/attestation/spdm_msrt_resp_msg.py#L365
export function parseHopperGpuMode(report: string): "spt" | "mpt" | "ppcie" {
  return gpuModeField(report).mode;
}

// Also locate the exact signed field for the collateral probe.
export function gpuModeField(report: string) {
  const reject = () => { throw new TeeError("TEE_GPU_MODE_REJECTED"); };
  if (typeof report !== "string" || report.length > 24 * 1024) return reject();
  const bytes = Buffer.from(report, "base64");
  if (bytes.toString("base64") !== report || bytes.length < 37 + 8 + 32 + 2 + 96 ||
    bytes[0] !== 0x11 || bytes[1] !== 0xe0 || bytes[37] !== 0x11 || bytes[38] !== 0x60 || !bytes[41]) return reject();
  const records = bytes.readUIntLE(42, 3);
  let offset = 37 + 8 + records + 32;
  if (records === 0 || offset + 2 + 96 > bytes.length) return reject();
  const size = bytes.readUInt16LE(offset); offset += 2;
  const end = offset + size;
  if (size === 0 || end + 96 !== bytes.length) return reject();
  const v2 = bytes.subarray(offset, offset + MAGIC.length).equals(MAGIC);
  if (v2) {
    // https://docs.nvidia.com/attestation/specs/latest/opaque-data-format.html
    // Profile zero, major two, compatible minor/patch, zero padding.
    if (offset + 12 > end || bytes.readUInt16LE(offset + 6) !== 0 || bytes[offset + 8] !== 2 || bytes[offset + 11] !== 0) return reject();
    offset += 12;
  }
  const fields = new Map<number, Buffer>();
  let modeOffset = 0;
  const width = v2 ? 6 : 4;
  while (offset < end) {
    if (offset + width > end) return reject();
    const type = bytes.readUInt16LE(offset), length = bytes.readUInt16LE(offset + width - 2);
    const kind = v2 ? bytes.readUInt16LE(offset + 2) : 0;
    offset += width;
    if (fields.has(type) || length === 0 || offset + length > end) return reject();
    const value = bytes.subarray(offset, offset + length);
    if (v2 ? !typedField(type, kind, value) : type < 1 || type > 36 ||
      (type === 12 && length % 4 !== 0) || (type === 22 && length % 8 !== 0)) return reject();
    if (type === 36) modeOffset = offset;
    fields.set(type, value);
    offset += length;
  }
  const integer = (type: number): bigint => {
    const field = fields.get(type);
    if (!field || field.length > 8) return reject();
    let value = 0n;
    for (let index = field.length - 1; index >= 0; index--) value = (value << 8n) | BigInt(field[index]!);
    return value;
  };
  if (!v2 && integer(34) !== 1n) return reject();
  const feature = integer(36);
  if (feature > 2n) return reject();
  const mode = (["spt", "mpt", "ppcie"] as const)[Number(feature)]!;
  return { mode, v2, modeOffset };
}
