import assert from "node:assert/strict";
import { explicitRoute, qualificationGeneration, QUALIFICATION_POLICY, selectedStage, type Stage } from "./live-pi-routes.js";
import { completeStage, summarizeProbe, toolFollowUp } from "./live-pi-probe.js";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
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
const root = process.cwd();
const piBinary = process.env.PI_TEE_LIVE_PI_BINARY;
const childCli = resolve(root, "node_modules/@earendil-works/pi-coding-agent/dist/cli.js");
if (generation === "v3" || (provider === "tinfoil" && !pinned && !publicCandidate)) {
  const { qualifiedV3Child, qualifiedV3Gateway } = await import("../packages/tinfoil/dist/worker-profile.js");
  // The child resolves a fresh catalog. No requested ID rules out a v3 fallback.
  assert.ok(piBinary === undefined && realpathSync(root) === realpathSync(fileURLToPath(new URL("../", import.meta.url))) &&
    qualifiedV3Child(childCli), "V3 requires the locked Pi CLI in this checkout.");
  if (generation === "v3")
    assert.ok(pinned === "tinfoil-gateway" && qualifiedV3Gateway(process.argv[3]), "V3 is not qualified for this route, model or runtime.");
}
const nearRoute = provider === "nearai" ? pinned : undefined;
const tinfoilRoute = pinned === "tinfoil-direct" || pinned === "tinfoil-gateway" ? pinned : undefined;
assert.ok(!publicProduction || (provider === "tinfoil" && !publicCandidate), "Select the production Tinfoil public policy separately from candidate registration.");
const testPolicy = generation ? QUALIFICATION_POLICY : process.env.PI_TEE_POLICY ?? (publicCandidate || publicProduction ? QUALIFICATION_POLICY : "trust-provider-and-host");
const cancelStreaming = process.argv.includes("--cancel-stream");
const only = selectedStage(process.argv.slice(3));
let stage: Stage | "setup" = "setup";
let failure = "setup or process failure";
function check(ok: unknown, classification: string) {
  if (!ok) { failure = classification; throw new Error(); }
}
assert.ok(provider === "nearai" || provider === "tinfoil" || provider === "chutes" || provider === "privatemode", "Pass nearai, tinfoil, chutes or privatemode, optionally followed by a model ID.");
const keyName = provider === "nearai" ? "NEARAI_API_KEY" : provider === "chutes" ? "CHUTES_API_KEY" : provider === "privatemode" ? "PRIVATEMODE_API_KEY" : "TINFOIL_API_KEY";
const key = process.env[keyName];
assert.ok(key, `Set ${keyName} without placing it in command arguments.`);
const policyName = "PI_TEE_POLICY";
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
    }) + "\\n");
  });
}
`);
const probeModule = JSON.stringify(resolve("scripts/live-pi-probe.ts"));
if (tinfoilRoute) await writeFile(entry, `
import { createTinfoilProvider } from ${JSON.stringify(resolve("packages/tinfoil/dist/index.js"))};
import { registerTinfoilProbe } from ${probeModule};
export default async function(pi) {
  const integration = createTinfoilProvider({route:"${tinfoilRoute === "tinfoil-direct" ? "direct" : "gateway"}",
    requiredGeneration:"${generation}",policy:"${QUALIFICATION_POLICY}"});
  await integration.initializeCatalog();
  registerTinfoilProbe(pi, integration);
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
// Use the real extension (including its policy and automatic route selection).
// Wrap only the child's native registration, before Pi can enter either stream.
const functional = provider === "tinfoil" && !tinfoilRoute;
const childEntry = functional ? join(scratch, "guarded.ts") : entry;
if (functional) await writeFile(childEntry, `
import load from ${JSON.stringify(entry)};
import { registerTinfoilProbe } from ${probeModule};
export default async function(pi) {
  let registered = false;
  await load({ ...pi, registerProvider(provider) {
    if (registered || provider.id !== "tinfoil") throw Error("Unexpected provider registration");
    registered = true;
    registerTinfoilProbe(pi, { provider });
  } });
  if (!registered) throw Error("Missing provider registration");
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
      ...(${provider !== "tinfoil"} && ++requests > 4 ? { model: "live-test-request-limit" } : {}),
    };
  });
  pi.on("after_provider_response", async event => {
    if (${provider !== "tinfoil"}) writeSync(3, JSON.stringify({type:"live_response_headers",ok:event.status === 200}) + "\\n");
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
  const current: Stage = options.cancel ? "cancel" : options.tool ? "tools" : options.thinking ? "reasoning" : "completion";
  stage = current;
  const env: NodeJS.ProcessEnv = { ...process.env, PI_CODING_AGENT_DIR: agentDir, [policyName]: testPolicy,
    PI_TEE_LIVE_MODEL: model, PI_TEE_LIVE_STAGE: current, PI_NEARAI_MODEL_VISIBILITY: "tee",
    PI_TEE_LIVE_THINKING: options.thinking && options.thinking !== "off" ? "1" : "0",
    PI_TEE_LIVE_CANCEL: options.cancel && !cancelStreaming ? "1" : "0" };
  delete env.NEARAI_API_KEY;
  delete env.TINFOIL_API_KEY;
  delete env.CHUTES_API_KEY;
  delete env.PRIVATEMODE_API_KEY;
  // The real key is in Pi's isolated store: a successful call also checks stored-key precedence.
  env[keyName] = "synthetic-invalid-environment-key";
  const args = [...(piBinary ? [] : [childCli]),
    "--provider", provider!, "--model", model, "--thinking", options.thinking ?? "off",
    "--no-session", "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-mcp",
    "--system-prompt", "Follow the user's synthetic test instructions concisely.",
    "-e", childEntry, "-e", testExtension,
    ...(options.tool ? ["--tools", "synthetic_echo"] : ["--no-tools"]),
    "--mode", options.cancel ? "rpc" : "json", ...(options.cancel ? [] : ["-p", prompt]),
  ];
  const child = spawn(piBinary ?? process.execPath, args, { cwd, env, stdio: ["pipe", "pipe", "pipe", "pipe"] });
  const events: Event[] = [];
  let pending = "";
  let bytes = 0;
  let timedOut = false, overflow = false, malformed = false, metadataBytes = 0;
  child.stdin.on("error", () => { malformed = true; });
  let abortSent = false;
  let headersSeen = false;
  let streamSeen = false;
  const records: Event[] = [];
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
    if (bytes > 4 * 1024 * 1024) { overflow = true; terminate(); return; }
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
    metadataBytes += Buffer.byteLength(chunk);
    if (metadataBytes > 16384) { overflow = true; terminate(); return; }
    metadata += chunk;
    let newline: number;
    while ((newline = metadata.indexOf("\n")) !== -1) {
      const line = metadata.slice(0, newline); metadata = metadata.slice(newline + 1);
      let event: Event;
      try { event = JSON.parse(line); } catch { malformed = true; continue; }
      if (!event || typeof event !== "object" || Array.isArray(event)) { malformed = true; continue; }
      if (nearRoute && event.type === "live_route_report") nearReports.push(event);
      if (provider === "tinfoil") records.push(event);
      if (event.type === "live_response_headers" && event.ok === true) {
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
  try { exitCode = await new Promise<number | null>(resolve => { child.once("close", resolve); child.once("error", () => resolve(null)); }); }
  finally { clearTimeout(deadline); if (forceTimer) clearTimeout(forceTimer); }
  const assistants = events.filter(e => e.type === "message_end" && e.message?.role === "assistant").map(e => e.message);
  const truncated = metadata.length !== 0;
  if (tinfoilRoute) {
    const receipt = summarizeProbe(current, tinfoilRoute, generation!, events, records,
      { timeout: timedOut, overflow, truncated, malformed, childFailed: exitCode !== 0 });
    console.log("OBSERVED: " + JSON.stringify(receipt));
    check(receipt.verified, "incomplete or rejected dispatch evidence");
    console.log(`PASS: ${tinfoilRoute} ${generation} A1/H1/G1/X2 on ${assistants.length} assistant dispatch(es).`);
  }
  check(!timedOut && !overflow && !truncated && !malformed && exitCode === 0, "child process or metadata failure");
  if (functional) check(completeStage(current, events, records) &&
    assistants.every(message => message.provider === provider && message.model === model),
    "incomplete or rejected dispatch evidence");
  check(assistants.length > 0, "no completed assistant");
  if (nearRoute) {
    assert.equal(nearReports.length, assistants.length, "Missing NEAR route report.");
    for (const report of nearReports) {
      assert.ok(report.route === nearRoute && report.code === 3 && [1, 2].includes(report.host) && report.gpu === 3 && report.egress === 3, `Expected ${nearRoute} A3/H1-or-H2/G3/X3.`);
      console.log(`PASS: ${nearRoute} A3 H${report.host} G3 X3.`);
    }
  }
  return { events, assistants, headersSeen, streamSeen };
}

function accepted(assistants: Event[]) {
  const rejected = assistants.find(m => m.stopReason === "error" || m.stopReason === "aborted");
  check(!rejected, "inference rejected");
  check(assistants.some(m => m.usage?.totalTokens > 0), "missing positive usage");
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
  if (provider === "tinfoil") check(models.filter(m => m.provider === provider && m.id === model).length === 1,
    "ambiguous provider or model");
  console.log(`${only ? "PARTIAL" : "FULL RUN"}: ${provider} native login and catalog; ${only ?? "all applicable stages"}.`);

  if (!only || only === "completion") {
    const basic = await runCli(model, "Reply with exactly PI_TEE_OK.");
    accepted(basic.assistants);
    check(basic.assistants.some(m => m.content?.some((p: Event) => p.type === "text" && p.text.trim() === "PI_TEE_OK")), "Synthetic completion marker missing.");
    console.log(`PASS: ${provider} Pi CLI completion, usage, and stored-key precedence.`);
  }
  if (!only || only === "tools") {
    const tools = await runCli(model, 'Call synthetic_echo exactly once with value "pi-tee-π". After reading the tool result, reply with exactly PI_TEE_TOOL_OK.', { tool: true });
    accepted(tools.assistants);
    check(toolFollowUp(tools.events), "missing successful tool execution or exact final reply");
    console.log(`PASS: ${provider} Pi CLI Unicode tool call, execution, and result follow-up.`);
  }
  const supportsReasoning = models.find(m => m.id === model)?.reasoning;
  check(only !== "reasoning" || supportsReasoning, "reasoning not advertised");
  if ((!only || only === "reasoning") && supportsReasoning) {
    // Effort-only models such as GLM-5.3 may skip thinking at low effort.
    const reasoning = await runCli(model, "What is 17 times 19? Reason briefly, then reply with exactly 323.", { thinking: "medium" });
    accepted(reasoning.assistants);
    check(reasoning.assistants.some(m => m.content?.some((p: Event) => p.type === "thinking" && p.thinking.trim())), "missing reasoning content");
    check(reasoning.assistants.some(m => m.content?.some((p: Event) => p.type === "text" && p.text.includes("323"))), "missing arithmetic answer");
    console.log(`PASS: ${provider} Pi CLI reasoning and final text.`);
  }

  if (!only || only === "cancel") {
    const cancelled = await runCli(model, "Count slowly from one to one thousand, one number per line. Do not use tools.", { cancel: true });
    check(!cancelled.assistants.some(m => m.stopReason === "error"), "request failed before abort");
    check(cancelled.headersSeen, "response instrumentation missing");
    if (cancelStreaming) check(cancelled.streamSeen, "streaming delta missing");
    check(cancelled.assistants.at(-1)?.stopReason === "aborted", "abort failed");
    check(cancelled.events.some(e => e.type === "response" && e.id === "cancel" && e.success), "abort acknowledgment missing");
    console.log(`PASS: ${provider} Pi RPC cancellation ${cancelStreaming ? "after a live text delta" : "at the response-consumption barrier"}.`);
  }
  console.log(only ? "PARTIAL: selected stage passed; not a full suite." : "PASS: full applicable suite.");
} catch {
  // Even assertion messages can retain private input. Only print local classifications.
  console.error(`FAIL: ${stage}: ${failure}.`);
  process.exitCode = 1;
} finally {
  if (oldPolicy === undefined) delete process.env[policyName]; else process.env[policyName] = oldPolicy;
  if (oldVisibility === undefined) delete process.env.PI_NEARAI_MODEL_VISIBILITY; else process.env.PI_NEARAI_MODEL_VISIBILITY = oldVisibility;
  await rm(scratch, { recursive: true, force: true });
}
