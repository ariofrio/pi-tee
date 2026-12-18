import type { AuthenticatedSnpReport } from "../packages/core/src/snp-report.js";

// Synthetic SEV-SNP reports: only the unauthenticated fields used to select
// AMD collateral are filled in. Nothing here is signed by AMD.
export function syntheticSnpReport(options: { cpuid?: number[]; chip?: number[]; reported?: number[]; reportData?: Uint8Array } = {}) {
  const report = new Uint8Array(0x4a0);
  const view = new DataView(report.buffer);
  view.setUint32(0, 5, true);
  report.set(options.reported ?? [1, 3, 3, 8, 0, 0, 0, 0x76], 0x180);
  report.set(options.cpuid ?? [0x1a, 0x02, 0x01], 0x188);
  report.set(options.chip ?? [0xc0, 0xff, 0xee, 0, 0x11, 0x22, 0x33, 0x44], 0x1a0);
  if (options.reportData) report.set(options.reportData, 0x50);
  return report;
}

export function authenticated(overrides: Partial<AuthenticatedSnpReport> = {}): AuthenticatedSnpReport {
  return {
    cpu: "1a/02/01", chipId: "c0ffee0011223344", reportData: "ab".repeat(64), hostData: "cd".repeat(32), measurement: "5c".repeat(48),
    version: 5, policy: "0x30000", platformInfo: "0x65", build: 10, api: [1, 58],
    current: [3, 3, 8, 0x76, 1], launch: [3, 3, 8, 0x76, 1], reported: [3, 3, 8, 0x76, 1], committed: [3, 3, 8, 0x76, 1], ...overrides,
  };
}
