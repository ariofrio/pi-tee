import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, link, lstat, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { test, type TestContext } from "node:test";
import { promisify } from "node:util";

async function directory(t: TestContext) {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/v3-cache-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function run(dir: string, mode: string) {
  const { stdout } = await promisify(execFile)(process.execPath, [...(process.versions.bun ? [] : ["--import", "tsx"]),
    "tests/fixtures/tinfoil-v3-cache.ts", dir, mode], { timeout: 30000, env: { PATH: process.env.PATH, HOME: resolve(".scratch/work"), XDG_CACHE_HOME: dir, BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0" } });
  return JSON.parse(stdout);
}
const posix = { timeout: 120000, skip: process.platform === "win32" || !process.getuid };
const warm = { rest: 0, listings: 0, inspected: 1, checks: 1, results: ["ok"] };

test("another process reauthenticates all v3 proofs without REST and discovers a changed configuration", posix, async t => {
  const dir = await directory(t);
  const first = await run(dir, "cold");
  assert.deepEqual(first, { ...warm, rest: 8, listings: 1 });
  assert.deepEqual(await run(dir, "warm"), warm);
  assert.deepEqual(await run(dir, "stale"), { ...warm, results: ["TEE_CONFIG_FRESHNESS_REJECTED"] });
  assert.deepEqual(await run(dir, "expired"), { ...warm, results: ["TEE_PUBLIC_BUILD_REJECTED"] });
  assert.deepEqual(await run(dir, "warm"), warm);
  const changed = await run(dir, "changed");
  assert.deepEqual(changed, { ...warm, rest: 4, listings: 1 });
  assert.deepEqual(await run(dir, "changed-warm"), warm);
  for (const name of await readdir(dir)) {
    const path = join(dir, name);
    assert.equal((await lstat(path)).mode & 0o777, 0o600);
    const text = await readFile(path, "utf8");
    assert.ok(!text.includes("PRIVATE_"));
    for (const encoded of text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) ?? [])
      assert.ok(!Buffer.from(encoded, "base64").toString().includes("PRIVATE_"));
  }
});

test("failed verification publishes nothing, forged proofs cannot authorize, and fresh success repairs poison", posix, async t => {
  const dir = await directory(t);
  assert.deepEqual((await run(dir, "reject")).results, ["TEE_GUEST_SOURCE_REJECTED"]);
  assert.deepEqual(await readdir(dir), []);
  assert.notDeepEqual((await run(dir, "abort")).results, ["ok"]);
  assert.deepEqual(await readdir(dir), []);
  assert.equal((await run(dir, "cold")).rest, 8);
  for (const role of ["witness", "guest", "engine"]) {
    const file = join(dir, (await readdir(dir)).find(f => f.startsWith(role + "-"))!);
    const text = await readFile(file, "utf8");
    const forged = text.replace(/"tree":"[^"]+"/, '"tree":"' + Buffer.from('{"sha":"forged"}').toString("base64") + '"');
    assert.notEqual(forged, text);
    await writeFile(file, forged);
    const recovered = await run(dir, "recover");
    assert.deepEqual(recovered.results, ["ok"]);
    assert.equal(recovered.checks, 2);
    assert.ok(recovered.rest > 0 && recovered.rest <= 8);
    assert.deepEqual(await run(dir, "warm"), warm);
  }
});

test("quota exhaustion stops discovery and preserves authenticated warm proofs", posix, async t => {
  const dir = await directory(t);
  await run(dir, "cold");
  const unavailable = "TEE_PUBLIC_ARTIFACT_UNAVAILABLE";
  assert.deepEqual(await run(dir, "changed-warm"), { ...warm, rest: 1, checks: 0, results: [unavailable] });
  assert.deepEqual(await run(dir, "changed-warm"), { ...warm, checks: 0, results: [unavailable] });
  assert.deepEqual(await run(dir, "warm"), warm);
  assert.deepEqual(await run(await directory(t), "last"), { ...warm, rest: 1, checks: 0, results: [unavailable] });
  assert.deepEqual(await run(await directory(t), "secondary"), { ...warm, rest: 8, listings: 1, checks: 0, results: [unavailable] });
  assert.deepEqual(await run(await directory(t), "limit"), { rest: 1, listings: 0, inspected: 2, checks: 0, results: [unavailable, unavailable] });
});

test("private v3 storage ignores injected delivery by default and unsafe directories, symlinks or hardlinks", posix, async t => {
  const dir = await directory(t);
  for (const mode of ["injected", "wrong-owner", "no-owner"])
    assert.equal((await run(dir, mode)).rest, 8);
  assert.deepEqual(await readdir(dir), []);
  await chmod(dir, 0o777);
  assert.equal((await run(dir, "cold")).rest, 8);
  assert.deepEqual(await readdir(dir), []);
  await chmod(dir, 0o700);
  const other = await directory(t);
  await symlink(other, join(dir, "alias"));
  assert.equal((await run(join(dir, "alias", "cache"), "cold")).rest, 8);
  assert.deepEqual(await readdir(other), []);
  await run(dir, "cold");
  const file = join(dir, (await readdir(dir)).find(f => f.startsWith("witness-"))!);
  await chmod(file, 0o644);
  assert.ok((await run(dir, "cold")).rest > 0);
  assert.equal((await lstat(file)).mode & 0o777, 0o644);
  await chmod(file, 0o600);
  const target = join(other, "target");
  await link(file, target);
  assert.ok((await run(dir, "cold")).rest > 0);
  assert.equal((await lstat(target)).nlink, 2);
  await rm(file);
  await symlink(target, file);
  assert.ok((await run(dir, "cold")).rest > 0);
  assert.ok((await lstat(file)).isSymbolicLink());
});

test("a broken or oversized slot cannot poison discovery or make a substituted proof authoritative", posix, async t => {
  const dir = await directory(t);
  await run(dir, "cold");
  const path = join(dir, (await readdir(dir)).find(f => f.startsWith("witness-"))!);
  const entry = JSON.parse(await readFile(path, "utf8"));
  for (const data of ["{", " ".repeat(512 * 1024 + 1), JSON.stringify({ ...entry, key: "other" })]) {
    await writeFile(path, data);
    assert.deepEqual(await run(dir, "cold"), { ...warm, rest: 4, listings: 1 });
  }
  entry.proof.attestations = Buffer.from(JSON.stringify({ attestations: [{ bundle: { dsseEnvelope: { payload: "forged" } } }] })).toString("base64");
  await writeFile(path, JSON.stringify(entry));
  const rejected = await run(dir, "warm");
  assert.equal(rejected.checks, 1);
  assert.deepEqual(rejected.results, ["TEE_PUBLIC_ARTIFACT_UNAVAILABLE"]);
});

test("a directory redirected during verification receives no staged proof", posix, async t => {
  const base = await directory(t);
  const dir = join(base, "cache");
  await mkdir(dir + "-other", { mode: 0o700 });
  assert.deepEqual((await run(dir, "swap")).results, ["ok"]);
  assert.deepEqual(await readdir(dir + "-other"), []);
});

test("concurrent v3 publishers leave only complete private proofs", posix, async t => {
  const dir = await directory(t);
  const runs = await Promise.all(Array.from({ length: 3 }, () => run(dir, "cold")));
  assert.ok(runs.every(r => r.results[0] === "ok"));
  assert.deepEqual(await run(dir, "warm"), warm);
  assert.ok((await readdir(dir)).every(name => !name.endsWith(".tmp")));
});
