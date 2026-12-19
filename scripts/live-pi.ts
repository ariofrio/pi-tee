import assert from "node:assert/strict";
import { explicitRoute, qualificationGeneration, QUALIFICATION_POLICY, verifyTinfoilDispatches } from "./live-pi-routes.js";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { createAgentSessionServices } from "@earendil-works/pi-coding-agent";

// Opt-in, billable tests. Credentials come from the caller's environment only.
const provider = process.argv[2];
const publicCandidate = process.argv.includes("--public-builds-candidate");
assert.ok(!publicCandidate || provider === "tinfoil", "The public-build candidate is Tinfoil only.");
const publicProduction = process.argv.includes("--public-builds");
const gateway = process.argv.includes("--gateway");
const direct = process.argv.includes("--direct");
const pinned = explicitRoute(provider, process.argv.slice(3));
const generation = qualificationGeneration(provider, process.argv.slice(3), process.env);
if (generation === "v3") {
  const { V3_DISPATCH_ENABLED } = await import("../packages/tinfoil/dist/worker-profile.js");
  assert.ok(V3_DISPATCH_ENABLED, "The compiled v3 dispatch gate is closed.");
}
const nearRoute = provider === "nearai" ? pinned : undefined;
const tinfoilRoute = pinned === "tinfoil-direct" || pinned === "tinfoil-gateway" ? pinned : undefined;
assert.ok(!publicProduction || (provider === "tinfoil" && !publicCandidate), "Select the production Tinfoil public policy separately from candidate registration.");
const testPolicy = generation ? QUALIFICATION_POLICY : process.env.PI_TEE_POLICY ?? (publicCandidate || publicProduction ? QUALIFICATION_POLICY : "trust-provider-and-host");
const cancelStreaming = process.argv.includes("--cancel-stream");
const cancelOnly = process.argv.includes("--cancel-only") || cancelStreaming;
assert.ok(provider === "nearai" || provider === "tinfoil" || provider === "chutes" || provider === "privatemode", "Pass nearai, tinfoil, chutes or privatemode, optionally followed by a model ID.");
const keyName = provider === "nearai" ? "NEARAI_API_KEY" : provider === "chutes" ? "CHUTES_API_KEY" : provider === "privatemode" ? "PRIVATEMODE_API_KEY" : "TINFOIL_API_KEY";
const key = process.env[keyName];
assert.ok(key, `Set ${keyName} without placing it in command arguments.`);
const policyName = "PI_TEE_POLICY";
const root = process.cwd();
const piBinary = process.env.PI_TEE_LIVE_PI_BINARY;
assert.ok(!piBinary || isAbsolute(piBinary), "A test Pi binary must use an absolute path.");
await mkdir(".scratch/work", { recursive: true });
const scratch = await mkdtemp(resolve(".scratch/work/pi-live-"));
const cwd = join(scratch, "project");
const agentDir = join(scratch, "agent");
const entry = direct ? join(scratch, "direct.ts") : gateway ? join(scratch, "gateway.ts") : publicCandidate ? join(scratch, "public-candidate.ts") : resolve("packages", provider, "dist/extension.js");
if (nearRoute) await writeFile(entry, `
import { writeSync } from "node:fs";
import { createNearProvider } from ${JSON.stringify(resolve("packages/nearai/dist/index.js"))};
export default async function(pi) {
  const integration = createNearProvider({route:"${direct ? "direct" : "gateway"}"});
  await integration.initializeCatalog();
  pi.registerProvider(integration.provider);
  pi.on("message_end", async event => {
    if (event.message.role !== "assistant") return;
    const security = integration.getReport().routeDecisions?.find(route => route.picked)?.security;
    if (security) writeSync(3, JSON.stringify({type:"live_route_report",route:security.route,
      code:security.code,host:security.host,gpu:security.gpu,egress:security.egress,
      hardware:security.observed.filter(value=>/^Intel (UpToDate|OutOfDate)$|^Authenticated SEV-SNP /.test(value)),
    }) + "\\n");
  });
}
`);
if (tinfoilRoute) await writeFile(entry, `
import { writeSync } from "node:fs";
import { createTinfoilProvider } from ${JSON.stringify(resolve("packages/tinfoil/dist/index.js"))};
export default async function(pi) {
  const integration = createTinfoilProvider({route:"${tinfoilRoute === "tinfoil-direct" ? "direct" : "gateway"}",
    requiredGeneration:"${generation}",policy:"${QUALIFICATION_POLICY}"});
  await integration.initializeCatalog();
  pi.registerProvider(integration.provider);
  // Sample the current dispatch before consuming its response, including RPC cancellation.
  let dispatch = 0;
  pi.on("before_provider_request", () => { dispatch++; });
  pi.on("after_provider_response", event => {
    const picked = integration.getReport().routeDecisions?.filter(route => route.picked);
    const security = picked?.length === 1 && picked[0].accepted && picked[0].route === picked[0].security?.route && picked[0].security;
    if (event.status !== 200 || !security?.cpuVerified) {
      writeSync(3, JSON.stringify({type:"live_route_report",dispatch}) + "\\n");
      return;
    }
    writeSync(3, JSON.stringify({type:"live_route_report",dispatch,route:security.route,workerGeneration:security.workerGeneration,
      code:security.code,host:security.host,gpu:security.gpu,egress:security.egress,
      gatewayDisclosed:security.observed.some(value=>value.includes("unattested billing gateway")),
    }) + "\\n");
  });
}
`);
if (publicCandidate) await writeFile(entry, `
import { createTeeProvider } from ${JSON.stringify(resolve("packages/core/dist/index.js"))};
import { parseTinfoilCatalog, TINFOIL_BASE_URL } from ${JSON.stringify(resolve("packages/tinfoil/dist/index.js"))};
import { PUBLIC_BUILD_PROFILE } from ${JSON.stringify(resolve("packages/tinfoil/dist/public-session.js"))};
const profile = PUBLIC_BUILD_PROFILE;
export default async function(pi) {
  // Synthetic candidate registration; it does not change production routing.
  const integration = createTeeProvider({
    id:"tinfoil",name:"Tinfoil public candidate",baseUrl:TINFOIL_BASE_URL,apiKeyEnv:"TINFOIL_API_KEY",policy:"public-builds,egress=metadata",
    parseCatalog:parseTinfoilCatalog,assumptions:[],publicBuildProfile:profile,
    openSdkTransport:async()=>{throw Error("No SDK fallback");},
  });
  await integration.initializeCatalog();
  pi.registerProvider(integration.provider);
}
`);
const testExtension = join(scratch, "synthetic.ts");
await mkdir(cwd);
await mkdir(agentDir, { mode: 0o700 });
await writeFile(join(agentDir, "settings.json"), JSON.stringify({ compaction: { enabled: false }, retry: { enabled: false } }));
await writeFile(testExtension, `
import { writeSync } from "node:fs";
export default function(pi) {
  let requests = 0;
  pi.on("before_provider_request", event => {
    const payload = event.payload;
    return { ...payload,
      ...(Object.hasOwn(payload, "max_tokens") ? { max_tokens: process.env.PI_TEE_LIVE_THINKING === "1" ? 2048 : 1024 } : { max_completion_tokens: process.env.PI_TEE_LIVE_THINKING === "1" ? 2048 : 1024 }),
      ...(++requests > 4 ? { model: "live-test-request-limit" } : {}),
    };
  });
  pi.on("after_provider_response", async event => {
    writeSync(3, JSON.stringify({type:"live_response_headers",status:event.status}) + "\\n");
    // A test-only response-consumption barrier lets RPC abort reach a fast stream.
    if (process.env.PI_TEE_LIVE_CANCEL === "1") await new Promise(resolve => setTimeout(resolve, 1000));
  });
  pi.registerTool({
    name: "synthetic_echo", label: "Synthetic echo", description: "Echo the synthetic test value.",
    parameters: { type: "object", properties: {value: {type:"string"}}, required:["value"], additionalProperties:false },
    async execute(_id, args) {
      if(args.value !== "pi-tee-π") throw Error("unexpected synthetic value");
      return {content:[{type:"text",text:"echo:"+args.value}],details:{}};
    },
  });
}
`);

type Event = Record<string, any>;

async function runCli(model: string, prompt: string, options: { tool?: boolean; thinking?: string; cancel?: boolean } = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env, PI_CODING_AGENT_DIR: agentDir, [policyName]: testPolicy, PI_NEARAI_MODEL_VISIBILITY: "tee", PI_TEE_LIVE_THINKING: options.thinking && options.thinking !== "off" ? "1" : "0", PI_TEE_LIVE_CANCEL: options.cancel && !cancelStreaming ? "1" : "0" };
  delete env.NEARAI_API_KEY;
  delete env.TINFOIL_API_KEY;
  delete env.CHUTES_API_KEY;
  delete env.PRIVATEMODE_API_KEY;
  // The real key is in Pi's isolated store: a successful call also checks stored-key precedence.
  env[keyName] = "synthetic-invalid-environment-key";
  const args = [...(piBinary ? [] : [resolve(root, "node_modules/@earendil-works/pi-coding-agent/dist/cli.js")]),
    "--provider", provider!, "--model", model, "--thinking", options.thinking ?? "off",
    "--no-session", "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-mcp",
    "--system-prompt", "Follow the user's synthetic test instructions concisely.",
    "-e", entry, "-e", testExtension,
    ...(options.tool ? ["--tools", "synthetic_echo"] : ["--no-tools"]),
    "--mode", options.cancel ? "rpc" : "json", ...(options.cancel ? [] : ["-p", prompt]),
  ];
  const child = spawn(piBinary ?? process.execPath, args, { cwd, env, stdio: ["pipe", "pipe", "pipe", "pipe"] });
  const events: Event[] = [];
  let pending = "";
  let bytes = 0;
  let timedOut = false;
  let abortSent = false;
  let headersSeen = false;
  let streamSeen = false;
  const tinfoilReports: Event[] = [];
  const nearReports: Event[] = [];
  let forceTimer: ReturnType<typeof setTimeout> | undefined;
  const terminate = () => {
    child.kill("SIGTERM");
    forceTimer ??= setTimeout(() => child.kill("SIGKILL"), 5000);
  };
  const abort = () => {
    if (abortSent) return;
    abortSent = true;
    child.stdin.write(JSON.stringify({ type: "abort", id: "cancel" }) + "\n");
  };
  const deadline = setTimeout(() => { timedOut = true; terminate(); }, 120_000);
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    bytes += Buffer.byteLength(chunk);
    if (bytes > 4 * 1024 * 1024) { timedOut = true; terminate(); return; }
    pending += chunk;
    let newline: number;
    while ((newline = pending.indexOf("\n")) !== -1) {
      const line = pending.slice(0, newline); pending = pending.slice(newline + 1);
      let event: Event;
      try { event = JSON.parse(line); } catch { continue; }
      if (!event || typeof event !== "object") continue;
      events.push(event);
      if (!options.cancel) continue;
      if (cancelStreaming && event.type === "message_update" && event.assistantMessageEvent?.type === "text_delta") {
        streamSeen = true;
        abort();
      }
      if (event.type === "agent_end" || (event.type === "response" && event.id === "cancel")) child.stdin.end();
    }
  });
  // Pi redirects extension stdout to stderr in RPC mode. Use a dedicated metadata pipe.
  let metadata = "";
  const metadataPipe = child.stdio[3] as import("node:stream").Readable;
  metadataPipe.setEncoding("utf8");
  metadataPipe.on("data", (chunk: string) => {
    metadata += chunk;
    if (metadata.length > 4096) { timedOut = true; terminate(); return; }
    let newline: number;
    while ((newline = metadata.indexOf("\n")) !== -1) {
      const line = metadata.slice(0, newline); metadata = metadata.slice(newline + 1);
      let event: Event;
      try { event = JSON.parse(line); } catch { continue; }
      if (event.type === "live_route_report") {
        if (nearRoute) nearReports.push(event);
        if (tinfoilRoute) tinfoilReports.push(event);
      }
      if (event.type === "live_response_headers" && event.status === 200) {
        headersSeen = true;
        if (options.cancel && !cancelStreaming) abort();
      }
    }
  });
  // Consume diagnostics without writing provider data or credentials to ordinary logs.
  child.stderr.resume();
  if (options.cancel) child.stdin.write(JSON.stringify({ type: "prompt", id: "prompt", message: prompt }) + "\n");
  else child.stdin.end();
  let exitCode: number | null;
  try { exitCode = await new Promise<number | null>((resolve, reject) => { child.once("close", resolve); child.once("error", reject); }); }
  finally { clearTimeout(deadline); if (forceTimer) clearTimeout(forceTimer); }
  assert.ok(!timedOut, "Pi live test timed out or exceeded its output cap.");
  assert.equal(exitCode, 0, "Pi CLI did not exit cleanly.");
  const assistants = events.filter(e => e.type === "message_end" && e.message?.role === "assistant").map(e => e.message);
  assert.ok(assistants.length > 0, "Pi produced no completed assistant message.");
  if (tinfoilRoute) {
    assert.equal(metadata, "", "Truncated Tinfoil dispatch metadata.");
    verifyTinfoilDispatches(tinfoilRoute, assistants.length, tinfoilReports, generation!);
    console.log(`PASS: ${tinfoilRoute} ${generation} A1/H1/G1/X2 on ${assistants.length} assistant dispatch(es).`);
  }
  if (nearRoute) {
    assert.equal(nearReports.length, assistants.length, "Missing NEAR route report.");
    for (const report of nearReports) {
      assert.ok(report.route === nearRoute && report.code === 3 && [1, 2].includes(report.host) && report.gpu === 3 && report.egress === 3, `Expected ${nearRoute} A3/H1-or-H2/G3/X3.`);
      console.log(`PASS: ${nearRoute} A3 H${report.host} G3 X3; ${report.hardware.map((line: string) => line.replace(/\.$/, "")).join(", ")}.`);
    }
  }
  return { events, assistants, headersSeen, streamSeen };
}

function accepted(assistants: Event[]) {
  const rejected = assistants.find(m => m.stopReason === "error" || m.stopReason === "aborted");
  assert.ok(!rejected, `Pi rejected live inference: ${/^TEE_[A-Z_]+$/.test(rejected?.errorMessage ?? "") ? rejected!.errorMessage : "unspecified terminal error"}`);
  assert.ok(assistants.some(m => m.usage?.totalTokens > 0), "No positive usage was returned.");
}

const oldPolicy = process.env[policyName];
const oldVisibility = process.env.PI_NEARAI_MODEL_VISIBILITY;
try {
  process.env[policyName] = testPolicy;
  process.env.PI_NEARAI_MODEL_VISIBILITY = "tee";
  const services = await createAgentSessionServices({ cwd, agentDir, resourceLoaderOptions: {
    noExtensions: true, noSkills: true, noPromptTemplates: true, additionalExtensionPaths: [entry],
  } });
  assert.equal(services.diagnostics.filter(e => e.type === "error").length, 0, "Pi loader reported an error.");
  assert.equal(services.resourceLoader.getExtensions().errors.length, 0, "Extension loading failed.");
  const credential = await services.modelRuntime.login(provider, "api_key", {
    prompt: async prompt => { assert.equal(prompt.type, "secret"); return key; }, notify: () => undefined,
  });
  assert.equal(credential.type, "api_key");
  assert.equal((await stat(join(agentDir, "auth.json"))).mode & 0o777, 0o600, "Pi credential file must be owner-only.");
  const models = services.modelRuntime.getProvider(provider)!.getModels();
  const requestedModel = process.argv[3]?.startsWith("--") ? undefined : process.argv[3];
  const model = requestedModel ?? models.find(m => m.id === (provider === "nearai" ? "Qwen/Qwen3.6-35B-A3B-FP8" : "gpt-oss-120b"))?.id ?? models[0]?.id;
  assert.ok(model && models.some(m => m.id === model), "Chosen model is absent from the selected policy catalog.");
  console.log(`PASS: ${provider} ${direct ? "compiled direct adapter" : gateway ? "compiled gateway adapter" : publicCandidate ? "compiled public-build candidate" : "compiled extension"}, native secret login, and catalog (${model}).`);

  if (!cancelOnly) {
    const basic = await runCli(model, "Reply with exactly PI_TEE_OK.");
    accepted(basic.assistants);
    assert.ok(basic.assistants.some(m => m.content?.some((p: Event) => p.type === "text" && p.text.trim() === "PI_TEE_OK")), "Synthetic completion marker missing.");
    console.log(`PASS: ${provider} Pi CLI completion, usage, and stored-key precedence.`);

    const tools = await runCli(model, 'Call synthetic_echo exactly once with value "pi-tee-π". After reading the tool result, reply with exactly PI_TEE_TOOL_OK.', { tool: true });
    accepted(tools.assistants);
    assert.equal(tools.events.filter(e => e.type === "tool_execution_end" && e.toolName === "synthetic_echo" && !e.isError).length, 1, "Expected one successful synthetic tool execution.");
    assert.ok(tools.assistants.some(m => m.content?.some((p: Event) => p.type === "text" && p.text.trim() === "PI_TEE_TOOL_OK")), "Tool result follow-up marker missing.");
    console.log(`PASS: ${provider} Pi CLI Unicode tool call, execution, and result follow-up.`);

    if (models.find(m => m.id === model)?.reasoning) {
      // Effort-only models such as GLM-5.3 may skip thinking at low effort.
      const reasoning = await runCli(model, "What is 17 times 19? Reason briefly, then reply with exactly 323.", { thinking: "medium" });
      accepted(reasoning.assistants);
      assert.ok(reasoning.assistants.some(m => m.content?.some((p: Event) => p.type === "thinking" && p.thinking.trim())), "No reasoning content was observed.");
      assert.ok(reasoning.assistants.some(m => m.content?.some((p: Event) => p.type === "text" && p.text.includes("323"))), "Expected arithmetic answer missing.");
      console.log(`PASS: ${provider} Pi CLI reasoning and final text.`);
    }
  }

  const cancelled = await runCli(model, "Count slowly from one to one thousand, one number per line. Do not use tools.", { cancel: true });
  const failure = cancelled.assistants.find(m => m.stopReason === "error");
  assert.ok(!failure, `Cancellation request failed before abort: ${/^TEE_[A-Z_]+$/.test(failure?.errorMessage ?? "") ? failure!.errorMessage : "unspecified terminal error"}`);
  assert.equal(cancelled.headersSeen, true, "Cancellation response instrumentation was not observed.");
  if (cancelStreaming) assert.equal(cancelled.streamSeen, true, "Cancellation did not exercise a streaming text delta.");
  assert.equal(cancelled.assistants.at(-1)?.stopReason, "aborted", "RPC cancellation did not abort the request.");
  assert.ok(cancelled.events.some(e => e.type === "response" && e.id === "cancel" && e.success), "RPC abort was not acknowledged.");
  console.log(`PASS: ${provider} Pi RPC cancellation ${cancelStreaming ? "after a live text delta, without a consumption barrier" : "at the response-consumption barrier"}.`);
} catch (error) {
  // Credential synchronization errors can retain credentials; never print the error object.
  console.error(error instanceof assert.AssertionError ? error.message : `FAIL: ${provider} live Pi setup/test failed.`);
  process.exitCode = 1;
} finally {
  if (oldPolicy === undefined) delete process.env[policyName]; else process.env[policyName] = oldPolicy;
  if (oldVisibility === undefined) delete process.env.PI_NEARAI_MODEL_VISIBILITY; else process.env.PI_NEARAI_MODEL_VISIBILITY = oldVisibility;
  await rm(scratch, { recursive: true, force: true });
}
