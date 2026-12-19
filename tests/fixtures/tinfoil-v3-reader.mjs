import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { ProofStore, RestBackoff, proofDirectory } from "../../packages/tinfoil/src/v3-cache.ts";

// Interleave real atomic renames with the reader's filesystem calls in an
// isolated process. Never modify the in-flight descriptor's contents.
const dir = process.argv[2], path = join(dir, "rest-reset");
const root = await proofDirectory(true, dir);
assert.ok(root);
const open = fs.open, start = 1800000000000;
const publish = async seconds => {
  await fs.writeFile(path + ".new", String(start + seconds * 1000), { flag: "wx", mode: 0o600 });
  await fs.rename(path + ".new", path);
};
const results = {};
for (const mode of ["before-open", "after-open", "after-stat", "closing", "churn", "abort"]) {
  let now = start, opens = 0, calls = 0;
  Date.now = () => now;
  const controller = new AbortController();
  const memory = new Map();
  const store = new ProofStore(root, memory, controller.signal);
  const check = () => store.github(async () => { calls++; return new Response(null); }, "https://api.github.com/");
  await publish(120);
  const extend = async () => {
    await publish(600);
    now = start + 121000;
  };
  fs.open = async (...args) => {
    if (args[0] !== path) return open(...args);
    opens++;
    if (mode === "churn") await publish(-1);
    if (opens === 1 && mode === "before-open") await extend();
    const file = await open(...args);
    if (opens !== 1) return file;
    if (mode === "after-open" || mode === "abort") await extend();
    if (mode === "abort") controller.abort();
    if (mode === "after-stat" || mode === "closing") {
      const hook = mode === "after-stat" ? "stat" : "close";
      const original = file[hook].bind(file);
      file[hook] = async (...params) => {
        const result = await original(...params);
        await extend();
        return result;
      };
    }
    return file;
  };
  syncBuiltinESMExports();
  try {
    await check();
  } catch (error) {
    if (mode === "abort") assert.equal(error, controller.signal.reason);
    else assert.ok(error instanceof RestBackoff);
  }
  results[mode] = calls;
  assert.ok(opens > 0 && opens <= (mode === "abort" ? 1 : 3));
  fs.open = open;
  syncBuiltinESMExports();
  if (["before-open", "after-open", "after-stat"].includes(mode))
    assert.equal(Number(memory.get("rest-reset")), start + 600000);
  if (mode === "churn") assert.equal(memory.has("rest-reset"), false);
  if (mode !== "abort") {
    now = start + 601000;
    assert.equal((await check()).status, 200);
    assert.equal(calls, results[mode] + 1);
  }
}
console.log(JSON.stringify(results));
