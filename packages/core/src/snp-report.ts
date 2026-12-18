import { readFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";
import { snpMeetsFloors } from "./cpu-floors.js";
import { TeeError } from "./policy.js";
import { SNP_ARTIFACTS } from "./snp-artifacts.js";
import { fetchUpstream, readBoundedBody, withAbort } from "./transport.js";
import { compileVerifiedWasm, runWasiCommand } from "./wasi.js";

/** Fields the packaged verifier authenticated. TCBs are bootloader, TEE, SNP, microcode, FMC. */
export interface AuthenticatedSnpReport {
  cpu: string; chipId: string; reportData: string; hostData: string; measurement: string;
  version: number; policy: string; platformInfo: string; build: number; api: [number, number];
  current: number[]; launch: number[]; reported: number[]; committed: number[];
}
export interface SnpReportInput { report: Uint8Array; vcek: Uint8Array; crl: Uint8Array; hostData: string }
export type SnpReportVerifier = (input: SnpReportInput, signal: AbortSignal) => Promise<AuthenticatedSnpReport>;

export const AMD_KDS_ORIGIN = "https://kdsintf.amd.com";
export const TURIN_CRL_URL = `${AMD_KDS_ORIGIN}/vcek/v1/Turin/crl`;
export const SNP_REPORT_VERIFIER_DIGEST = SNP_ARTIFACTS["snp-report-verifier.wasm"];

const reject = (): never => { throw new TeeError("TEE_CPU_POLICY_REJECTED"); };
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/**
 * KDS location of the VCEK for the report's chip and reported TCB. These
 * fields are unauthenticated here; they only select collateral, which the
 * verifier then binds to the signed report.
 */
export function turinVcekUrl(report: Uint8Array): string {
  if (report.length !== 0x4a0 || hex(report.subarray(0x188, 0x18b)) !== "1a0201") reject();
  const chip = report.subarray(0x1a0, 0x1a8);
  const [fmc, bootloader, tee, snp, r1, r2, r3, microcode] = report.subarray(0x180, 0x188);
  if (chip.every(byte => byte === 0) || report.subarray(0x1a8, 0x1e0).some(byte => byte !== 0) || r1 || r2 || r3 ||
      [fmc!, bootloader!, tee!, snp!].some(value => value > 127)) reject();
  return `${AMD_KDS_ORIGIN}/vcek/v1/Turin/${hex(chip)}?fmcSPL=${fmc}&blSPL=${bootloader}&teeSPL=${tee}&snpSPL=${snp}&ucodeSPL=${microcode}`;
}

let module: Promise<WebAssembly.Module> | undefined;
function compiled() {
  if (!module) {
    module = readFile(new URL("../wasm/snp-report-verifier.wasm.gz", import.meta.url)).catch(() => { throw new TeeError("TEE_VERIFIER_ARTIFACT_REJECTED"); }).then(bytes => {
      let wasm: Uint8Array<ArrayBuffer>;
      try { wasm = new Uint8Array(gunzipSync(bytes, { maxOutputLength: 64 * 1024 * 1024 })); } catch { throw new TeeError("TEE_VERIFIER_ARTIFACT_REJECTED"); }
      return compileVerifiedWasm(wasm, SNP_REPORT_VERIFIER_DIGEST);
    });
    module.catch(() => { module = undefined; });
  }
  return module;
}

const FIELDS = "api,build,chipId,committed,cpu,current,hostData,launch,measurement,platformInfo,policy,reportData,reported,version";
const isHex = (value: unknown, bytes: number) => typeof value === "string" && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value);
const isByte = (value: unknown) => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= 255;
function checked(value: any, hostData: string): AuthenticatedSnpReport {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join() !== FIELDS ||
      value.cpu !== "1a/02/01" || !isHex(value.chipId, 8) || !isHex(value.reportData, 64) || value.hostData !== hostData ||
      !isHex(value.measurement, 48) || !Number.isSafeInteger(value.version) || typeof value.policy !== "string" || typeof value.platformInfo !== "string" ||
      !isByte(value.build) || !Array.isArray(value.api) || value.api.length !== 2 || !value.api.every(isByte) ||
      ![value.current, value.launch, value.reported, value.committed].every(tcb => Array.isArray(tcb) && tcb.length === 5 && tcb.every(isByte))) reject();
  return value;
}

/** Runs the pinned, offline SEV-SNP report verifier: AMD signature, VCEK, CRL, hard minimum and HOST_DATA. */
export const runSnpReportVerifier: SnpReportVerifier = async (input, signal) => {
  const stdin = new TextEncoder().encode(JSON.stringify({
    report: Buffer.from(input.report).toString("base64"), vcek: Buffer.from(input.vcek).toString("base64"),
    crl: Buffer.from(input.crl).toString("base64"), hostData: input.hostData,
  }));
  const result = await runWasiCommand(await compiled(), { args: ["snp-report-verifier"], env: { TZ: "UTC" }, stdin, maxStdout: 16384, signal, timeoutMs: 60000 });
  if (result.code !== 0) reject();
  let parsed: unknown;
  try { parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(result.stdout)); } catch { reject(); }
  return checked(parsed, input.hostData);
};

const spl = (tcb: readonly number[]) => {
  const [bootloader, tee, snp, microcode, fmc] = tcb.map(value => value.toString(16).padStart(2, "0"));
  return `bootloader ${bootloader}, TEE ${tee}, SNP ${snp}, microcode ${microcode}, FMC ${fmc}`;
};

/** Call only with fields the verifier authenticated. H1 requires the shared SNP floors. */
export function rateAuthenticatedSnpHost(report: AuthenticatedSnpReport): { host: 1 | 2; observed: string[] } {
  const observed = [`Authenticated SEV-SNP ${report.cpu} firmware ${report.api[0]}.${report.api[1]} build ${report.build}; current TCB ${spl(report.current)}; launch TCB ${spl(report.launch)}.`];
  // The verifier rejected provisional firmware; Turin TCB order adds FMC last, as the floors do.
  const floors = snpMeetsFloors({ cpu: report.cpu, build: report.build, api: report.api, provisional: false, current: report.current, launch: report.launch });
  if (!floors) observed.push("SEV-SNP firmware is below pi-tee's floors");
  return { host: floors ? 1 : 2, observed };
}

// AMD's KDS answers repeated requests with 429 and a Retry-After of about ten
// seconds. Wait once if it asks, in decimal seconds, for at most 15; a 429
// without that header, or asking for longer, fails.
async function fetchCollateral(url: string, fetch: typeof globalThis.fetch, signal: AbortSignal, limit: number) {
  const patient: typeof globalThis.fetch = async (input, init) => {
    const response = await fetch(input, init);
    const header = response.headers.get("retry-after") ?? "";
    const after = response.status === 429 && /^[0-9]{1,2}$/.test(header) ? Number(header) : NaN;
    if (!(after <= 15)) return response;
    void response.body?.cancel().catch(() => undefined);
    await withAbort(new Promise(resolve => setTimeout(resolve, after * 1000)), signal);
    return fetch(input, init);
  };
  const response = await fetchUpstream(patient, url, { signal, redirect: "error" }, "evidence", "TEE_ATTESTATION_REJECTED");
  return readBoundedBody(response.body, limit, signal);
}

// Certificates are immutable for a chip and TCB and are verified on every use.
const vceks = new Map<string, Uint8Array>();
// Concurrent appraisals of one chip share a download, per fetch implementation.
// It has its own bounded lifetime, so one caller's cancellation cannot fail
// another; each caller waits only as long as its own signal allows.
const pending = new WeakMap<typeof globalThis.fetch, Map<string, Promise<Uint8Array>>>();
function shared(url: string, fetch: typeof globalThis.fetch, signal: AbortSignal, limit: number) {
  let downloads = pending.get(fetch);
  if (!downloads) pending.set(fetch, downloads = new Map());
  let download = downloads.get(url);
  if (!download) {
    downloads.set(url, download = fetchCollateral(url, fetch, AbortSignal.timeout(30000), limit));
    void download.catch(() => undefined).finally(() => downloads.delete(url));
  }
  return withAbort(download, signal);
}
/**
 * Fetches the VCEK and CRL from AMD's KDS and authenticates the report with
 * the packaged verifier against the expected HOST_DATA.
 */
export async function appraiseSnpReport(report: Uint8Array, hostData: string, options: {
  signal: AbortSignal; fetch?: typeof globalThis.fetch; verify?: SnpReportVerifier;
}): Promise<{ authenticated: AuthenticatedSnpReport; host: 1 | 2; observed: string[] }> {
  if (!isHex(hostData, 32)) reject();
  const signal = AbortSignal.any([options.signal, AbortSignal.timeout(60000)]);
  const fetch = options.fetch ?? globalThis.fetch;
  const vcekUrl = turinVcekUrl(report);
  const [vcek, crl] = await withAbort(Promise.all([
    vceks.get(vcekUrl) ?? shared(vcekUrl, fetch, signal, 16 * 1024),
    fetchCollateral(TURIN_CRL_URL, fetch, signal, 64 * 1024),
  ]), signal);
  const authenticated = checked(await (options.verify ?? runSnpReportVerifier)({ report, vcek, crl, hostData }, signal), hostData);
  if (!options.fetch && !options.verify) {
    if (vceks.size >= 64) vceks.delete(vceks.keys().next().value!);
    vceks.set(vcekUrl, vcek);
  }
  return { authenticated, ...rateAuthenticatedSnpHost(authenticated) };
}
