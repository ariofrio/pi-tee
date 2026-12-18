import { TeeError } from "pi-tee-core";

// A deliberately closed subset of the Contrast 1.24.1 profile shipped by
// Privatemode. Go's JSON decoder otherwise ignores unknown fields and folds
// case. The SDK still validates the values against the authenticated evidence.
type Check = (value: unknown) => boolean;
const string: Check = value => typeof value === "string" && value.length > 0;
const bool: Check = value => typeof value === "boolean";
const uint: Check = value => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const list = (check: Check): Check => value => Array.isArray(value) && value.length > 0 && value.every(check);
const object = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
const shape = (fields: Record<string, Check>): Check => value =>
  object(value) && Object.keys(value).length === Object.keys(fields).length &&
  Object.entries(fields).every(([key, check]) => Object.hasOwn(value, key) && check(value[key]));

const workload = { SANs: list(string), WorkloadSecretID: string };
const ordinary = shape(workload);
const coordinator = shape({ ...workload, Role: value => value === "coordinator" });
const profile = shape({
  Policies: value => object(value) && Object.values(value).filter(coordinator).length === 1 &&
    Object.entries(value).every(([hash, policy]) => /^[a-f0-9]{64}$/.test(hash) && (ordinary(policy) || coordinator(policy))),
  ReferenceValues: shape({
    snp: list(shape({
      Platform: string, ProductName: string, TrustedMeasurement: string, APEIP: string,
      MinimumTCB: shape({ BootloaderVersion: uint, TEEVersion: uint, SNPVersion: uint, MicrocodeVersion: uint }),
      GuestPolicy: shape({
        ABIMinor: uint, ABIMajor: uint, SMT: bool, MigrateMA: bool, Debug: bool, SingleSocket: bool,
        CXLAllowed: bool, MemAES256XTS: bool, RAPLDis: bool, CipherTextHidingDRAM: bool, PageSwapDisable: bool,
      }),
      PlatformInfo: shape({ SMTEnabled: bool, ECCEnabled: bool, AliasCheckComplete: bool }),
      MinimumMitigationVector: uint, AllowedChipIDs: list(string),
    })),
    tdx: list(shape({
      Platform: string, MinTCBEvaluationDataNumber: uint, MrTd: string, MrSeam: string,
      Rtmrs: value => Array.isArray(value) && value.length === 4 && value.every(string),
      Xfam: string, AllowedPIIDs: list(string), MemoryIntegrity: bool, SMTDisabled: bool, StaticPlatform: bool,
    })),
  }),
  SeedshareOwnerPubKeys: list(string),
});

export function checkManifestSchema(bytes: Uint8Array) {
  try {
    const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const parsed = JSON.parse(raw);
    // Require a lossless JSON round trip apart from whitespace outside
    // strings. In particular, never let duplicate keys collapse into one.
    if (profile(parsed) && JSON.stringify(parsed) === raw.replace(/"(?:[^"\\]|\\.)*"|\s+/g, part => part.startsWith('"') ? part : "")) return;
  } catch { /* Fixed status, never include untrusted input. */ }
  throw new TeeError("TEE_MANIFEST_SCHEMA_REJECTED");
}
