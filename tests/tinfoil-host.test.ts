import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

const runtime = process.version === "v26.15.0" && process.platform === "linux" && process.arch === "x64" && !process.versions.bun;
const agent = "node_modules/@earendil-works/pi-coding-agent";
const model = "llama3-3-70b";
const pin = [resolve("scripts/live-pi.ts"), "tinfoil", model, "--public-builds", "--gateway", "--v3", "--completion-only"];

(runtime ? test : test.skip)("only the locked Pi CLI tree can dispatch through the default extension and pinned child", () => {
  mkdirSync(".scratch/work", { recursive: true });
  const scratch = mkdtempSync(resolve(".scratch/work/pi-host-"));
  try {
    // Even a byte-identical second installation is not the extension's peer.
    const other = join(scratch, "second-agent");
    cpSync(agent, other, { recursive: true });
    mkdirSync(join(scratch, "node_modules/@earendil-works"), { recursive: true });
    symlinkSync(other, join(scratch, agent), "dir");
    // Ordinary wrappers import the real CLI without changing startup arguments.
    const wrapper = join(scratch, "wrapper.mjs");
    writeFileSync(wrapper, `import ${JSON.stringify(join(other, "dist/bundle/cli.js"))};`);
    const registration = (file: string, options: string) => {
      const path = join(scratch, file);
      writeFileSync(path, `
        import { createTinfoilProvider } from ${JSON.stringify(resolve("packages/tinfoil/dist/index.js"))};
        export default async pi => {
          const app = createTinfoilProvider(${options});
          await app.initializeCatalog();
          pi.registerProvider(app.provider);
        };
      `);
      return path;
    };
    const auto = registration("auto.mjs", "");
    const custom = registration("custom.mjs", '{ route: "gateway", requiredGeneration: "v3" }');
    const alias = join(scratch, "pi");
    symlinkSync(join(other, "dist/cli.js"), alias);
    const run = (args: readonly string[], result: string, cwd: string, env: Record<string, string>) => {
      const home = mkdtempSync(join(scratch, "home-"));
      const counter = join(home, "counter");
      writeFileSync(counter, "");
      mkdirSync(join(home, ".pi/agent"), { recursive: true });
      writeFileSync(join(home, ".pi/agent/settings.json"), JSON.stringify({ retry: { enabled: false } }));
      const tsx = args[0] === pin[0] ? "--import=" + import.meta.resolve("tsx") + " " : "";
      const child = spawnSync(process.execPath, args, { cwd, encoding: "utf8", timeout: 60000,
        env: { PATH: process.env.PATH, HOME: home, XDG_CACHE_HOME: home, PI_OFFLINE: "1",
          ...(tsx && { PI_TEE_POLICY: "public-builds,egress=metadata" }), TEST_COUNTER: counter, TEST_RESULT: result,
          TEST_MODEL: tsx ? model : args[args.indexOf("--model") + 1]!,
          NODE_OPTIONS: tsx + "--import=" + new URL("./fixtures/tinfoil-host.mjs", import.meta.url).href, ...env } });
      assert.equal(child.signal, null, args === pin ? "harness" : args[0]);
      return { status: child.status, output: child.stdout + child.stderr, trace: readFileSync(counter, "utf8").trim().split("\n") };
    };
    const synthetic = { TINFOIL_API_KEY: "synthetic-offline" };
    for (const [cli, response, expected, extension, id = model] of [
      [resolve(agent, "dist/cli.js"), "ok", "6 6 3 0", resolve("tests/fixtures/tinfoil-hosted.ts")],
      [wrapper, "ok", "0 0 0 0", auto, "inkling-2-small"],
      [wrapper, "ok", "0 0 0 0", custom],
      [resolve(agent, "dist/cli.js"), "ok", "1 1 1 0", auto, "inkling-2-small"],
      [resolve(agent, "dist/bundle/cli.js"), "ok", "1 1 1 0", custom],
      [alias, "ok", "0 0 0 0", custom],
      [alias, "ok", "0 0 0 0"],
      [join(other, "dist/bundle/cli.js"), "ok", "0 0 0 0"],
      [resolve(agent, "dist/bundle/cli.js"), "ok", "1 1 1 0"],
      [resolve("node_modules/.bin/pi"), "412", "1 1 1 0"],
      [resolve(agent, "dist/cli.js"), "g3", "1 1 0 0"],
    ] as const) {
      const { output, trace } = run([cli, "--provider", "tinfoil", "--model", id, "--thinking", "off",
        "--no-session", "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-mcp", "--no-tools",
        "-e", extension ?? resolve("packages/tinfoil/dist/extension.js"), "--mode", "json", "-p", "Reply PI_TEE_OK."], response, scratch, synthetic);
      assert.deepEqual(trace, ["catalog", expected]);
      assert.equal(output.includes('"stopReason":"stop"'), expected !== "0 0 0 0" && response === "ok");
      assert.equal(output.includes('"stopReason":"error"'), expected === "0 0 0 0" || response !== "ok");
    }
    // No key in these processes. Host validation must precede the key preflight.
    for (const [args, cwd, env] of [
      [pin, scratch, {}],
      [pin, process.cwd(), { PI_TEE_LIVE_PI_BINARY: alias }],
      [pin, process.cwd(), { PI_TEE_LIVE_PI_BINARY: resolve(agent, "dist/cli.js") }],
      [pin, process.cwd(), { PI_TEE_LIVE_PI_BINARY: "" }],
      [pin.slice(0, 4), process.cwd(), { PI_TEE_LIVE_PI_BINARY: alias }],
      [[pin[0]!, "tinfoil", "gpt-oss-120b", "--public-builds"], process.cwd(), { PI_TEE_LIVE_PI_BINARY: resolve("node_modules/.bin/pi") }],
      [[pin[0]!, "tinfoil", "gpt-oss-120b"], scratch, {}],
      [[pin[0]!, "tinfoil", "--public-builds"], process.cwd(), { PI_TEE_LIVE_PI_BINARY: "" }],
    ] as const) {
      const { status, output, trace } = run(args, "ok", cwd, env);
      assert.equal(status, 1);
      assert.match(output, /V3 requires the locked Pi CLI/);
      assert.deepEqual(trace, ["0 0 0 0"]);
    }
    for (const flag of ["--public-builds", "--public-builds-candidate"]) {
      const requested = flag === "--public-builds" ? "inkling-2-small" : "deepseek-v4-1-flash";
      const replacement = flag === "--public-builds" ? "kimi-k3-1-pro" : "glm-5-3";
      const args = [pin[0]!, "tinfoil", requested, flag, "--cancel-only"];
      const { output, trace, status } = run(args, "ok", process.cwd(), { ...synthetic,
        TEST_MODEL: requested, TEST_REPLACEMENT: replacement });
      assert.equal(status, 1);
      assert.match(output, /FAIL: cancel: incomplete or rejected dispatch evidence/);
      assert.ok(!output.includes(replacement));
      assert.deepEqual(trace, ["catalog", "catalog", "0 0 0 0", "0 0 0 0"]);
    }
    const { output, trace, status } = run(pin, "ok", process.cwd(), synthetic);
    assert.deepEqual(trace, ["catalog", "catalog", "1 1 1 0", "0 0 0 0"]);
    assert.equal(status, 0);
    assert.ok(output.includes("PASS: tinfoil-gateway v3 A1/H1/G1/X2"));
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});
