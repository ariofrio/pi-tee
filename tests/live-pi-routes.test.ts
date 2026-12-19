import assert from "node:assert/strict";
import { test } from "node:test";
import { explicitRoute, verifyTinfoilDispatches } from "../scripts/live-pi-routes.js";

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

test("every assistant dispatch needs exactly one matching strong Tinfoil route, including tool follow-up and abort", () => {
  for (const route of ["tinfoil-direct", "tinfoil-gateway"] as const) {
    const report = (dispatch: number) => ({ dispatch, route, code: 1, host: 1, gpu: 1, egress: 2,
      gatewayDisclosed: route === "tinfoil-gateway" });
    const first = report(1), second = report(2);
    verifyTinfoilDispatches(route, 1, [first]);
    verifyTinfoilDispatches(route, 2, [first, second]);
    for (const bad of [[], [second], [first], [first, first], [second, first], [first, second, second]])
      assert.throws(() => verifyTinfoilDispatches(route, 2, bad));
    for (const change of [{ route: "tinfoil-router" }, { code: 3 }, { host: 2 }, { gpu: 2 }, { egress: 3 },
      { gatewayDisclosed: !first.gatewayDisclosed }, { dispatch: 0 }]) {
      assert.throws(() => verifyTinfoilDispatches(route, 2, [{ ...first, ...change }, second]));
      assert.throws(() => verifyTinfoilDispatches(route, 2, [first, { ...second, ...change }]));
    }
  }
});
