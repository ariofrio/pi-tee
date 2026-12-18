import assert from "node:assert/strict";
import { test } from "node:test";
import { ISOLATION_CRITERIA, assessRoute, compareRoutes, isolationLevel, weakestRoute, type IsolationCriterion, type RouteSecurity } from "../packages/core/src/security.js";
import { parsePolicy } from "../packages/core/src/policy.js";
import { formatProviderReport } from "../packages/core/src/status.js";

const ids = Object.keys(ISOLATION_CRITERIA) as (keyof typeof ISOLATION_CRITERIA)[];
const criteria = (meeting: readonly string[]): IsolationCriterion[] =>
  ids.map(id => ({ id, status: meeting.includes(id) ? "meets" : "fails", detail: `synthetic ${id}` }));
const direct: RouteSecurity = { route: "tinfoil-direct", provider: "Tinfoil", cpuVerified: true, code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: [] };
const near: RouteSecurity = { route: "near-direct", provider: "NEAR", cpuVerified: true, code: 3, host: 1, gpu: 3, egress: 3, observed: [] };

test("isolation levels follow the C1–C9 criteria and default to trusted-code when unestablished", () => {
  assert.deepEqual(ids, ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9"]);
  assert.equal(isolationLevel(direct), 3, "no criteria: I3");
  assert.equal(isolationLevel({ ...direct, isolationCriteria: criteria(ids) }), 1);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: criteria(["C1", "C2", "C3", "C7", "C8"]) }), 2);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: criteria(["C1", "C2", "C3", "C7"]) }), 3);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: criteria(["C2", "C8"]) }), 3);
  // Partial or unknown never meets; a missing or duplicated weaker entry does not either.
  const all = criteria(ids);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: all.map(c => c.id === "C3" ? { ...c, status: "partial" } : c) }), 3);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: all.map(c => c.id === "C9" ? { ...c, status: "unknown" } : c) }), 2);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: all.filter(c => c.id !== "C4") }), 2);
  assert.equal(isolationLevel({ ...direct, isolationCriteria: [...all, { id: "C1", status: "fails", detail: "" }] }), 3);
  // Criteria cannot be established below A1 or without verified CPU evidence.
  assert.equal(isolationLevel({ ...near, isolationCriteria: all }), 3);
  assert.equal(isolationLevel({ ...direct, code: 2, egress: 3, isolationCriteria: all }), 3);
  assert.equal(isolationLevel({ ...direct, cpuVerified: false, isolationCriteria: all }), 3);
});

test("isolation is report-only: it never changes admission or route preference", () => {
  for (const policy of ["public-builds,egress=metadata", "public-builds", "public-builds-trust-host,egress=metadata", "trust-provider-and-host"]) {
    for (const route of [direct, near]) {
      const plain = assessRoute(parsePolicy(policy), route);
      for (const meeting of [[], ["C1", "C2", "C3", "C7", "C8"], ids]) {
        const rated = assessRoute(parsePolicy(policy), { ...route, isolationCriteria: criteria(meeting) });
        assert.equal(rated.accepted, plain.accepted, `${policy} ${route.route}`);
        assert.equal(rated.reason, plain.reason);
      }
    }
  }
  assert.equal(compareRoutes({ ...direct, isolationCriteria: criteria(ids) }, direct), 0);
  assert.equal(compareRoutes(direct, { ...direct, isolationCriteria: criteria(ids) }), 0);
});

test("isolation= is not an accepted policy setting; defaults are unchanged", () => {
  for (const value of ["separated", "confined", "trusted-code"]) {
    assert.throws(() => parsePolicy(`public-builds,egress=metadata,isolation=${value}`), /isolation is report-only/);
  }
  assert.equal(Object.hasOwn(parsePolicy(), "isolation"), false);
});

test("status reports the I level and every criterion, and unestablished routes as I3", () => {
  const settings = parsePolicy();
  const rated: RouteSecurity = { ...direct, isolationCriteria: criteria(["C2", "C8"]).map(c => c.id === "C1" ? { ...c, status: "partial" } : c.id === "C5" ? { ...c, status: "unknown" } : c) };
  const report = (security: RouteSecurity) => formatProviderReport({ provider: security.provider.toLowerCase(), policy: "public-builds,egress=metadata", settings,
    routeDecisions: [{ ...assessRoute(settings, security), picked: true }], lastRequest: "sdk-accepted", catalogModels: 1, assumptions: [],
    independentApproval: "not-established", protectedSession: "not-established", closedTrustSet: "not-established", publicBuildVerification: "not-established" });
  const text = report(rated);
  assert.match(text, /tinfoil-direct: A1 H1 G1 X2 B3 S3 I3/);
  assert.match(text, /I3 trusted-code/);
  assert.match(text, /report-only/);
  for (const id of ids) assert.match(text, new RegExp(`${id} ${ISOLATION_CRITERIA[id]}: (meets|partial|fails|unknown)`), id);
  assert.match(text, /C2 engine network confinement: meets — synthetic C2/);
  assert.match(text, /C1 enumerated exposure: partial/);
  assert.match(text, /C5 metadata channel: unknown/);
  const plain = report(near);
  assert.match(plain, /near-direct: A3 H1 G3 X3 I3/);
  assert.match(plain, /I3 trusted-code: isolation is not established/);
  assert.doesNotMatch(plain, /C1 enumerated exposure/);
  assert.match(report({ ...direct, isolationCriteria: criteria(["C1", "C2", "C3", "C7", "C8"]) }), /A1 H1 G1 X2 B3 S3 I2[\s\S]*I2 confined/);
  assert.match(report({ ...direct, isolationCriteria: criteria(ids) }), /A1 H1 G1 X2 B3 S3 I1[\s\S]*I1 separated/);
});

test("the weakest plaintext component sets the route's isolation", () => {
  const strong = { ...direct, isolationCriteria: criteria(ids) };
  assert.equal(isolationLevel(weakestRoute("tinfoil-direct", "Tinfoil", [strong, strong])), 1);
  assert.equal(isolationLevel(weakestRoute("tinfoil-direct", "Tinfoil", [strong, { ...direct, isolationCriteria: criteria(["C1", "C2", "C3", "C7", "C8"]) }])), 2);
  assert.equal(isolationLevel(weakestRoute("tinfoil-direct", "Tinfoil", [strong, direct])), 3, "a component without criteria leaves the route at I3");
  assert.equal(isolationLevel(weakestRoute("tinfoil-direct", "Tinfoil", [])), 3);
});
