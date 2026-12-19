import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { QUALIFICATION_POLICY, type Stage } from "../scripts/live-pi-routes.js";

// Count at the isolated transport, not from harness observations. The compiled
// v3 gate stays closed; generation checks also run in live-pi-probe.test.ts.
function run(route: "direct" | "gateway", mode: string, stage: Stage | "full", sends: number) {
  mkdirSync(".scratch/work", { recursive: true });
  const home = mkdtempSync(resolve(".scratch/work/cli-probe-"));
  try {
    const counter = join(home, "count");
    writeFileSync(counter, "");
    const fixture = pathToFileURL(resolve("tests/fixtures/live-pi-offline.mjs"));
    const result = spawnSync("node", ["--import", "tsx", "scripts/live-pi.ts", "tinfoil", "fixture", "--public-builds",
      "--" + route, "--classic", ...(stage === "full" ? [] : ["--" + stage + "-only"])], {
      encoding: "utf8", timeout: 90000, env: { PATH: process.env.PATH, HOME: home, PI_OFFLINE: "1",
        NODE_OPTIONS: "--import=" + fixture.href, PROBE_CASE: mode, PROBE_COUNTER: counter, TINFOIL_API_KEY: "synthetic-offline",
        PI_TEE_POLICY: QUALIFICATION_POLICY },
    });
    const output = result.stdout + result.stderr;
    const label = [route, mode, stage].join(" ");
    assert.equal(/PRIVATE_FIXTURE|synthetic-offline|fixture-longer|synthetic_echo|pi-tee-π/.test(output), false, label);
    assert.equal(readFileSync(counter).length, sends, label);
    assert.equal(result.status, mode === "ok" ? 0 : 1, label);
    assert.equal(output.includes("PASS: full applicable suite."), mode === "ok" && stage === "full", label);
    assert.equal(output.includes("PARTIAL: selected stage passed"), mode === "ok" && stage !== "full", label);
    const receipts = result.stdout.split("\n").filter(line => line.startsWith("OBSERVED: ")).map(line => JSON.parse(line.slice(10)));
    assert.equal(receipts.length, stage === "full" && mode === "ok" ? 4 : 1, label);
    assert.equal(receipts.every(r => r.verified), mode === "ok", label);
    if (mode === "drift" || mode === "fallback") assert.equal(receipts[0].dispatches[0]?.modelMatch, false, label);
    if (mode.startsWith("http-")) {
      const [dispatch] = receipts[0].dispatches;
      assert.equal(dispatch.pick, sends ? "verified" : "none");
      assert.equal(dispatch.upstream, "4xx");
      assert.equal(dispatch.upstreamHttp, Number(mode.slice(5)));
      assert.equal(dispatch.wire, "unobserved");
      assert.equal(dispatch.blocked, false);
    } else if (!["ok", "stale", "misnumbered"].includes(mode)) assert.equal(receipts[0].dispatches.at(-1)?.blocked, true, label);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

test("offline Pi CLI blocks unapproved invocations before transport and rejects stale response hooks", () => {
  run("direct", "unsolicited", "full", 1);
  run("gateway", "unsolicited", "reasoning", 1);
  run("gateway", "excess", "tools", 2);
  for (const mode of ["multiple", "failed", "wrong"]) run("direct", mode, "tools", 1);
  for (const mode of ["drift", "fallback"]) run("gateway", mode, "completion", 0);
  for (const mode of ["stale", "misnumbered"]) run("direct", mode, "tools", 2);
});

test("offline Pi CLI preserves failed HTTP diagnostics without retrying or advancing the suite", () => {
  run("direct", "http-429", "full", 0);
  run("gateway", "http-412", "full", 1);
});

test("offline Pi CLI permits the full suite and individual stages on both route pins", () => {
  for (const route of ["direct", "gateway"] as const) {
    run(route, "ok", "full", 5);
    for (const stage of ["completion", "tools", "reasoning", "cancel"] as const) run(route, "ok", stage, stage === "tools" ? 2 : 1);
  }
});
