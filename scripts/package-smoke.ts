import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { promisify } from "node:util";

const execute = promisify(execFile);
const root = resolve(".");
const lock = JSON.parse(await readFile(join(root, "package-lock.json"), "utf8")) as { packages: Record<string, { version?: string }> };
const lockedPi = Object.fromEntries(Object.entries(lock.packages)
  .filter(([path]) => /^node_modules\/@earendil-works\/[^/]+$/.test(path))
  .map(([path, entry]) => [path.slice("node_modules/".length), entry.version!]));
assert.ok(lockedPi["@earendil-works/pi-coding-agent"]);
// A sibling scratch directory prevents Node from falling back to this workspace's node_modules.
await mkdir("../work", { recursive: true });
const scratch = await mkdtemp(resolve("../work/pi-tee-package-smoke-"));
const packed = new Map<string, string>();
try {
  for (const name of ["core", "nearai", "tinfoil", "chutes", "privatemode"]) {
    const { stdout } = await execute("npm", ["pack", `./packages/${name}`, "--ignore-scripts", "--json", "--pack-destination", scratch], { cwd: root });
    const [result] = JSON.parse(stdout) as { filename: string; files: { path: string }[] }[];
    assert.ok(result);
    const files = result.files.map((file) => file.path);
    for (const file of ["LICENSE", "README.md", "dist/index.js", "dist/index.d.ts", ...(name === "core" ? [] : ["dist/extension.js"])]) assert.ok(files.includes(file), `${name} includes ${file}`);
    if (name === "core") for (const file of ["wasm/nvattest.wasm.gz", "wasm/nvattest.mjs", "wasm/THIRD_PARTY_LICENSES.txt", "wasm/snp-report-verifier.wasm.gz", "wasm/SNP_THIRD_PARTY_LICENSES.txt", "dist/nvattest-worker.js", "dist/nvattest-bridge.js"]) assert.ok(files.includes(file), `core includes ${file}`);
    if (name === "tinfoil") for (const file of ["wasm/tinfoil-public-build.wasm.gz", "wasm/tinfoil-v3.wasm.gz", "wasm/V3_THIRD_PARTY_LICENSES.txt", "wasm/THIRD_PARTY_LICENSES.txt"]) assert.ok(files.includes(file), `tinfoil includes ${file}`);
    if (name === "privatemode") for (const file of ["manifests/v1.68.0.json", "wasm/github-release-verifier.wasm.gz", "wasm/THIRD_PARTY_LICENSES.txt", "dist/release-artifacts.js", "dist/worker.js", "dist/sdk.js", "dist/evidence.js", "dist/manifest.js"]) assert.ok(files.includes(file), `privatemode includes ${file}`);
    packed.set(name, join(scratch, result.filename));
  }
  for (const name of ["nearai", "tinfoil", "chutes", "privatemode"]) {
    const directory = join(scratch, name);
    await mkdir(directory);
    // Pi is the host, not the package under test. Pi 1.0.x caret-ranges its sibling packages,
    // and later siblings drop exports it imports (earendil-works/pi#10865), so lock them.
    await writeFile(join(directory, "package.json"), JSON.stringify({ name: `isolated-${name}-smoke`, private: true, type: "module", overrides: lockedPi }));
    await execute("npm", ["install", "--prefer-offline", "--ignore-scripts", "--no-audit", "--no-fund", packed.get("core")!, packed.get(name)!], { cwd: directory, maxBuffer: 2 * 1024 * 1024 });
    for (const [pi, version] of Object.entries(lockedPi)) {
      const installed = JSON.parse(await readFile(join(directory, "node_modules", pi, "package.json"), "utf8")) as { version: string };
      assert.equal(installed.version, version, `${name} installs locked ${pi}`);
    }
    const sdkNames = { nearai: "@nearai/inference-sdk", tinfoil: "tinfoil", privatemode: "privatemode-ai" };
    // pi-tinfoil appraises Tinfoil's router itself, so it installs no vendor SDK.
    const otherSdks = Object.entries(sdkNames).filter(([provider]) => provider !== name || name === "tinfoil").map(([, sdk]) => sdk);
    for (const sdk of otherSdks) await assert.rejects(access(join(directory, "node_modules", sdk)), { code: "ENOENT" });
    const code = `
import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAgentSessionServices } from '@earendil-works/pi-coding-agent';
// A nested worktree can resolve an unrelated SDK in an ancestor checkout.
// The tarball's installed dependency tree must still exclude it.
for (const sdk of ${JSON.stringify(otherSdks)}) {
  try {
    assert.ok(!fileURLToPath(import.meta.resolve(sdk)).startsWith(resolve('node_modules') + '/'));
  } catch (error) {
    if (error.code !== 'ERR_MODULE_NOT_FOUND') throw error;
  }
}
assert.ok(fileURLToPath(import.meta.resolve('@earendil-works/pi-coding-agent')).startsWith(resolve('node_modules') + '/'));
assert.ok(fileURLToPath(import.meta.resolve('pi-tee-core')).startsWith(resolve('node_modules') + '/'));
const services = await createAgentSessionServices({
  cwd: resolve('project'), agentDir: resolve('agent'),
  resourceLoaderOptions: { additionalExtensionPaths: [resolve('node_modules/pi-${name}/dist/extension.js')] },
});
assert.deepEqual(services.resourceLoader.getExtensions().errors, []);
assert.equal(services.diagnostics.filter(entry => entry.type === 'error').length, 0);
const provider = services.modelRuntime.getProvider('${name}');
assert.ok(provider);
assert.deepEqual(provider.getModels(), []);
const credential = await services.modelRuntime.login('${name}', 'api_key', {
  prompt: async prompt => { assert.equal(prompt.type, 'secret'); return 'synthetic-smoke-key'; }, notify: () => undefined,
});
assert.equal(credential.type, 'api_key');
console.log('PASS: isolated ${name} tarball loads and logs in; offline catalog remains empty.');
`;
    await writeFile(join(directory, "smoke.mjs"), code);
    const { stdout } = await execute(process.execPath, ["smoke.mjs"], {
      cwd: directory, env: { ...process.env, PI_TEE_OFFLINE: "1", PI_TEE_POLICY: "public-builds,egress=metadata" },
    });
    process.stdout.write(stdout);
  }
} finally {
  await rm(scratch, { recursive: true, force: true });
}
