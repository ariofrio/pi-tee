import assert from "node:assert/strict";

export function explicitRoute(provider: string | undefined, args: readonly string[]) {
  const direct = args.includes("--direct"), gateway = args.includes("--gateway");
  assert.ok(!(direct && gateway), "Select only one live route.");
  if (!direct && !gateway) return;
  if (provider === "nearai") return direct ? "near-direct" : "near-gateway";
  assert.ok(provider === "tinfoil" && args.includes("--public-builds") && !args.includes("--public-builds-candidate"),
    "Explicit routes require NEAR or production Tinfoil --public-builds.");
  return direct ? "tinfoil-direct" : "tinfoil-gateway";
}

export function verifyTinfoilDispatches(route: "tinfoil-direct" | "tinfoil-gateway", assistants: number, reports: Record<string, unknown>[]) {
  assert.ok(assistants > 0 && reports.length === assistants, "Expected one Tinfoil route report per assistant dispatch.");
  for (const [i, report] of reports.entries()) {
    assert.ok(report.dispatch === i + 1 && report.route === route && report.code === 1 && report.host === 1 &&
      report.gpu === 1 && report.egress === 2 && report.gatewayDisclosed === (route === "tinfoil-gateway"),
      `Dispatch ${i + 1}: expected ${route} A1/H1/G1/X2 and matching credential boundary.`);
  }
}
