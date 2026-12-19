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

export const QUALIFICATION_POLICY = "public-builds,egress=metadata";

export function qualificationGeneration(provider: string | undefined, args: readonly string[], env: NodeJS.ProcessEnv) {
  const route = explicitRoute(provider, args);
  const flags = args[0] && !args[0].startsWith("-") ? args.slice(1) : args;
  const allowed = ["--public-builds", "--public-builds-candidate", "--direct", "--gateway", "--classic", "--v3", "--cancel-stream", "--cancel-only"];
  assert.ok(flags.every(flag => allowed.includes(flag)) && new Set(flags).size === flags.length, "Unexpected or duplicate live flags.");
  assert.ok(!(flags.includes("--cancel-stream") && flags.includes("--cancel-only")), "Select one cancellation mode.");
  const v3 = flags.includes("--v3"), classic = flags.includes("--classic");
  if (route !== "tinfoil-direct" && route !== "tinfoil-gateway") {
    assert.ok(!v3 && !classic, "Generation qualification requires pinned Tinfoil --public-builds.");
    return;
  }
  assert.ok(v3 !== classic, "Pinned Tinfoil requires either --v3 or --classic.");
  assert.ok(env.PI_TEE_POLICY === QUALIFICATION_POLICY && env.PI_TINFOIL_ROUTE === undefined && env.PI_TINFOIL_POLICY === undefined,
    "Set PI_TEE_POLICY=public-builds,egress=metadata and unset PI_TINFOIL_ROUTE and PI_TINFOIL_POLICY before qualification.");
  return v3 ? "v3" : "classic";
}

export function verifyTinfoilDispatches(route: "tinfoil-direct" | "tinfoil-gateway", assistants: number, reports: Record<string, unknown>[],
  generation: "v3" | "classic") {
  assert.ok(generation === "v3" || generation === "classic", "Expected an explicit worker generation.");
  assert.ok(assistants > 0 && reports.length === assistants, "Expected one Tinfoil route report per assistant dispatch.");
  for (const [i, report] of reports.entries()) {
    assert.ok(report.dispatch === i + 1 && report.route === route && report.workerGeneration === generation && report.code === 1 && report.host === 1 &&
      report.gpu === 1 && report.egress === 2 && report.gatewayDisclosed === (route === "tinfoil-gateway"),
      `Dispatch ${i + 1}: expected ${route} ${generation} A1/H1/G1/X2 and matching credential boundary.`);
  }
}
