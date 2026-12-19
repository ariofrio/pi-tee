import assert from "node:assert/strict";
import { test } from "node:test";
import { explicitRoute, qualificationGeneration, verifyTinfoilDispatches } from "../scripts/live-pi-routes.js";

test("live route selection distinguishes production Tinfoil from auto, candidate and NEAR", () => {
  for (const route of ["direct", "gateway"]) {
    assert.equal(explicitRoute("tinfoil", ["--public-builds", "--" + route]), "tinfoil-" + route);
    assert.equal(explicitRoute("nearai", ["--" + route]), "near-" + route);
    for (const flags of [[], ["--public-builds-candidate"], ["--public-builds", "--public-builds-candidate"]])
      assert.throws(() => explicitRoute("tinfoil", [...flags, "--" + route]));
    assert.throws(() => explicitRoute("chutes", ["--" + route]));
  }
  for (const id of ["nearai", "tinfoil"]) assert.throws(() => explicitRoute(id, ["--direct", "--gateway"]));
  assert.equal(explicitRoute("tinfoil", ["--public-builds"]), undefined);
  assert.equal(explicitRoute("tinfoil", ["--public-builds-candidate"]), undefined);
  assert.equal(explicitRoute("nearai", []), undefined);
});

test("only explicit production worker pins with the exact local policy can qualify a generation", () => {
  const env = { PI_TEE_POLICY: "public-builds,egress=metadata" };
  for (const route of ["--direct", "--gateway"]) {
    const flags = ["glm-5-3", "--public-builds", route];
    assert.throws(() => qualificationGeneration("tinfoil", flags, env));
    for (const generation of ["v3", "classic"]) {
      const args = [...flags, "--" + generation];
      assert.equal(qualificationGeneration("tinfoil", args, env), generation);
      assert.equal(qualificationGeneration("tinfoil", [...args, "--cancel-stream"], env), generation);
      for (const bad of [{}, { PI_TEE_POLICY: "trust-provider-and-host" }, { PI_TEE_POLICY: env.PI_TEE_POLICY + ",gpu=unchecked" },
        { PI_TEE_POLICY: env.PI_TEE_POLICY + ",verifier=nras" }, { ...env, PI_TINFOIL_POLICY: "" }, { ...env, PI_TINFOIL_ROUTE: "auto" }])
        assert.throws(() => qualificationGeneration("tinfoil", args, bad));
      for (const extra of [["--v3"], ["--classic"], ["--public-builds-candidate"], ["--gateway"], ["--cancel-only", "--cancel-stream"], ["--v33"], ["other"]])
        assert.throws(() => qualificationGeneration("tinfoil", [...args, ...extra], env));
    }
  }
  for (const flags of [["--v3"], ["--public-builds", "--v3"], ["--public-builds-candidate", "--v3"], ["--direct", "--v3"]])
    assert.throws(() => qualificationGeneration("tinfoil", flags, env));
  assert.throws(() => qualificationGeneration("nearai", ["--direct", "--v3"], env));
  assert.equal(qualificationGeneration("nearai", ["--direct"], {}), undefined);
  assert.equal(qualificationGeneration("tinfoil", ["--public-builds"], {}), undefined);
});

test("every assistant dispatch needs exactly one matching strong Tinfoil route, including tool follow-up and abort", () => {
  for (const route of ["tinfoil-direct", "tinfoil-gateway"] as const) {
    const report = (dispatch: number) => ({ dispatch, route, workerGeneration: "v3", code: 1, host: 1, gpu: 1, egress: 2,
      gatewayDisclosed: route === "tinfoil-gateway" });
    const first = report(1), second = report(2);
    verifyTinfoilDispatches(route, 1, [first], "v3");
    verifyTinfoilDispatches(route, 2, [first, second], "v3");
    const classic = { ...first, workerGeneration: "classic", observed: ["v3"] };
    verifyTinfoilDispatches(route, 1, [classic], "classic");
    assert.throws(() => verifyTinfoilDispatches(route, 1, [classic], "v3"));
    assert.throws(() => verifyTinfoilDispatches(route, 1, [first], "classic"));
    for (const bad of [[], [second], [first], [first, first], [second, first], [first, second, second]])
      assert.throws(() => verifyTinfoilDispatches(route, 2, bad, "v3"));
    for (const change of [{ route: "tinfoil-router" }, { code: 3 }, { host: 2 }, { gpu: 2 }, { egress: 3 },
      { gatewayDisclosed: !first.gatewayDisclosed }, { dispatch: 0 }, { workerGeneration: "classic" }, { workerGeneration: undefined }]) {
      assert.throws(() => verifyTinfoilDispatches(route, 2, [{ ...first, ...change }, second], "v3"));
      assert.throws(() => verifyTinfoilDispatches(route, 2, [first, { ...second, ...change }], "v3"));
    }
  }
});
