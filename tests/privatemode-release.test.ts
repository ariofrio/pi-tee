import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { isBuiltin } from "node:module";
import { mkdtemp, rm, writeFile, chmod, symlink, mkdir, stat, utimes } from "node:fs/promises";
import { resolve } from "node:path";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { formatProviderReport } from "../packages/core/src/status.js";
import { createPrivatemodeProvider } from "../packages/privatemode/src/index.js";
import { MANIFEST_CDN_URL, MANIFEST_SHA256, shippedManifestPolicy, manifestPolicyFromEnvironment } from "../packages/privatemode/src/manifest.js";
import { checkManifestSchema } from "../packages/privatemode/src/manifest-schema.js";
import { assertPublished, defaultDirectory, verifyManifestRelease } from "../packages/privatemode/src/release.js";

const signal = () => AbortSignal.timeout(30000);
const lookup = `https://api.github.com/repos/edgelesssys/privatemode-public/attestations/sha256:${MANIFEST_SHA256}?predicate_type=release&per_page=100`;

test("default admission fails before credentials when the CDN leads the immutable release", async () => {
  const calls: string[] = [];
  const adapter = createPrivatemodeProvider({
    policy: "trust-provider-and-host,code=fixed-private",
    recordAdmission: async () => assert.fail("must not journal an unauthenticated manifest"),
    networkFetch: async (url, init) => {
      calls.push(String(url));
      assert.equal(init?.redirect, "error");
      assert.equal(new Headers(init?.headers).has("Authorization"), false);
      if (String(url) === MANIFEST_CDN_URL) return new Response(Buffer.from((await shippedManifestPolicy.admit(signal())).bytes));
      return new Response("synthetic secret", { status: 404 });
    },
  });
  await adapter.initializeCatalog();
  const result = await adapter.provider.streamSimple(adapter.provider.getModels()[0]!,
    normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] }), { apiKey: "fixture-key" }).result();
  assert.equal(result.stopReason, "error");
  assert.deepEqual(calls, [MANIFEST_CDN_URL, lookup]);
  const report = formatProviderReport(adapter.getReport());
  assert.match(report, /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
  assert.match(report, /no public transparency log/);
  assert.match(report, /prior anonymous visibility relies on trusted local cache state/);
  assert.doesNotMatch(report, /synthetic secret|fixture-key|synthetic prompt/);
});

test("logged-cdn journals once after validation, never on schema rejection", { timeout: 60000 }, async () => {
  const previous = process.env.PI_PRIVATEMODE_MANIFEST_MODE;
  process.env.PI_PRIVATEMODE_MANIFEST_MODE = "logged-cdn";
  const events: string[] = [];
  let valid = false;
  try {
    const adapter = createPrivatemodeProvider({
      policy: "trust-provider-and-host,code=fixed-private",
      recordAdmission: async manifest => { events.push(manifest.sha256); },
      networkFetch: async url => {
        if (String(url) === MANIFEST_CDN_URL) {
          events.push("cdn");
          return valid ? new Response(Buffer.from((await shippedManifestPolicy.admit(signal())).bytes)) : Response.json({ Policies: {} });
        }
        events.push("bootstrap");
        return new Response(null, { status: 503 });
      },
    });
    await adapter.initializeCatalog();
    const request = () => adapter.provider.streamSimple(adapter.provider.getModels()[0]!,
      normalizeContext({ messages: [{ role: "user", content: "fixture", timestamp: 1 }] }), { apiKey: "fixture-key" }).result();
    await request();
    assert.match(adapter.getReport().routeDecisions![0]!.reason, /TEE_MANIFEST_SCHEMA_REJECTED/);
    assert.deepEqual(events, ["cdn"]);
    valid = true;
    await request();
    assert.deepEqual(events, ["cdn", "cdn", MANIFEST_SHA256, "bootstrap"]);
  } finally {
    if (previous === undefined) delete process.env.PI_PRIVATEMODE_MANIFEST_MODE;
    else process.env.PI_PRIVATEMODE_MANIFEST_MODE = previous;
  }
});

test("explicit manifest modes and legacy local pins do not silently switch authorities", () => {
  assert.equal(manifestPolicyFromEnvironment(undefined, { PI_PRIVATEMODE_MANIFEST_MODE: "hard-pin" }), shippedManifestPolicy);
  assert.throws(() => manifestPolicyFromEnvironment(undefined, { PI_PRIVATEMODE_MANIFEST_MODE: "release-attested", PI_PRIVATEMODE_MANIFEST_PATH: "pin" }), /TEE_WORKLOAD_PIN_REJECTED/);
  assert.throws(() => manifestPolicyFromEnvironment(undefined, { PI_PRIVATEMODE_MANIFEST_MODE: "other" }), /TEE_WORKLOAD_PIN_REJECTED/);
});

test("SDK 1.58 manifest guard rejects unknown, aliased, duplicate, missing or retyped fields", async () => {
  const raw = Buffer.from((await shippedManifestPolicy.admit(signal())).bytes).toString();
  checkManifestSchema(Buffer.from(raw));
  for (const changed of [
    raw.replace('"Policies"', '"MinimumAPIVersion":1,"Policies"'),
    raw.replace('"snp"', '"snpTurin":[],"snp"'),
    raw.replace('"SNPVersion"', '"FMCVersion":0,"SNPVersion"'),
    raw.replace('"Rtmrs"', '"Rtmr0Alternatives":[],"Rtmrs"'),
    raw.replace('"SANs"', '"sans"'), raw.replace('"Debug"', '"Debug":true,"Debug"'),
    raw.replace('"Debug": false,', ''), raw.replace('"Debug": false', '"Debug": 0'),
  ]) assert.throws(() => checkManifestSchema(Buffer.from(changed)), /TEE_MANIFEST_SCHEMA_REJECTED/);
});

test("public metadata must match the signed immutable release and asset", () => {
  const signed = { tag: "v2.0.1", id: "123" };
  const info = { tag_name: signed.tag, id: 123, immutable: true, draft: false, assets: [{ name: "manifest.json", digest: "sha256:" + MANIFEST_SHA256 }] };
  assertPublished(info, signed, MANIFEST_SHA256);
  for (const delta of [{ immutable: false }, { draft: true }, { tag_name: "v2.0.2" }, { id: 124 }, { assets: [] }, { assets: [...info.assets, ...info.assets] }])
    assert.throws(() => assertPublished({ ...info, ...delta }, signed, MANIFEST_SHA256), /TEE_MANIFEST_RELEASE_REJECTED/);
});

test("disk caching requires POSIX ownership and a process-released SQLite lock", () => {
  assert.equal(defaultDirectory() === undefined, process.platform === "win32" || typeof process.getuid !== "function" ||
    !isBuiltin(process.versions.bun ? "bun:sqlite" : "node:sqlite"));
});

// Bun's node:test compatibility layer ignores the skip option on Windows.
const diskTest = defaultDirectory() ? test : test.skip;
diskTest("a poisoned digest cache cannot authorize a manifest, including by symlink", { timeout: 60000 }, async () => {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/release-"));
  const file = resolve(dir, MANIFEST_SHA256);
  const fetch = async () => { throw Error("must not fall through to network"); };
  try {
    await writeFile(file, JSON.stringify({ bundle: {}, immutable: true, tag: "v2.0.1", verified: true }), { mode: 0o600 });
    await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_REJECTED/);
    await rm(file, { force: true });
    await symlink("missing", file);
    await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_REJECTED/);
    await chmod(dir, 0o755);
    await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_REJECTED/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

diskTest("empty discoveries fail closed and repeated cold lookups share a disk cooldown", async () => {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/release-"));
  let calls = 0;
  const fetch = async () => { calls++; return Response.json({ attestations: [] }); };
  try {
    for (let n = 0; n < 2; n++)
      await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
    assert.equal(calls, 1);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
diskTest("a killed discovery releases its lock but preserves the cooldown", { timeout: 60000 }, async () => {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/release-"));
  try {
    const args = process.versions.bun ? [] : ["--import", "tsx", "--input-type=module"];
    const child = spawnSync(process.execPath, [...args, "-e", `
      import { verifyManifestRelease } from "./packages/privatemode/src/release.ts";
      await verifyManifestRelease("a".repeat(64), AbortSignal.timeout(30000), async () => {
        process.kill(process.pid, "SIGKILL");
        return new Promise(() => {});
      }, ${JSON.stringify(dir)});
    `], { timeout: 30000 });
    assert.equal(child.signal, "SIGKILL", String(child.stderr));
    let calls = 0;
    const fetch = async () => { calls++; return Response.json({ attestations: [] }); };
    const lookup = () => verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir);
    await assert.rejects(lookup(), /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
    assert.equal(calls, 0, "the killed holder already consumed the reservation");
    await utimes(resolve(dir, "discovery"), new Date(1), new Date(1));
    await assert.rejects(lookup(), /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
    assert.equal(calls, 1, "expiry allows another process to discover without manual cleanup");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

diskTest("an expired reservation cannot be renewed during an in-flight quota reset", async () => {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/release-"));
  const path = resolve(dir, "discovery");
  const expire = () => utimes(path, new Date(1000), new Date(1000));
  const reset = Math.floor(Date.now() / 1000) + 1200;
  let calls = 0;
  const fetch = async () => {
    calls++;
    if (calls === 1) {
      // Simulate a slow response spanning the cooldown without sleeping.
      await expire();
      await Promise.allSettled(Array.from({ length: 16 }, () => verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir)));
    }
    return new Response(null, { status: 429, headers: { "x-ratelimit-reset": String(reset) } });
  };
  try {
    await writeFile(path, "", { mode: 0o600 });
    await expire();
    await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
    assert.equal(calls, 1);
    assert.ok((await stat(path)).mtimeMs >= (reset - 121) * 1000);
    await expire();
    await Promise.allSettled(Array.from({ length: 16 }, () => verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir)));
    assert.equal(calls, 2, "release the lock after failure and allow one renewal");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

diskTest("an exhausted GitHub quota defers discovery until reset", async () => {
  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/release-"));
  const reset = Math.floor(Date.now() / 1000) + 1200;
  const fetch = async () => Response.json({ attestations: [{ bundle: {} }] },
    { headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(reset) } });
  try {
    await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch, dir), /TEE_MANIFEST_RELEASE_UNAVAILABLE/);
    assert.ok((await stat(resolve(dir, "discovery"))).mtimeMs >= (reset - 121) * 1000);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("API claims alone cannot authorize a release through the shipped WASM verifier", { timeout: 60000 }, async () => {
  const fetch = async () => Response.json({ attestations: [{ verified: true, immutable: true, bundle: {} }] });
  await assert.rejects(verifyManifestRelease(MANIFEST_SHA256, signal(), fetch), /TEE_MANIFEST_RELEASE_REJECTED/);
});
