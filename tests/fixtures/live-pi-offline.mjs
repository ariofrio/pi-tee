// Loaded only in isolated test processes. Substitute a native synthetic provider
// at the extension boundary; run the real harness, Pi CLI and tool loop.
import { registerHooks, syncBuiltinESMExports } from "node:module";
import { Socket } from "node:net";
import fs from "node:fs";
import { createTeeProvider, upstreamFailure } from "pi-tee-core";

const mode = process.env.PROBE_CASE;
const offline = () => { throw Error("Network disabled"); };
Socket.prototype.connect = globalThis.fetch = offline;
registerHooks({ resolve(specifier, context, next) {
  if (specifier.endsWith("/packages/tinfoil/dist/index.js") ||
      (specifier === "./index.js" && context.parentURL?.endsWith("/packages/tinfoil/dist/extension.js"))) return { url: import.meta.url, shortCircuit: true };
  return next(specifier, context);
} });

const child = !!process.env.PI_CODING_AGENT_DIR;
if (child) {
  const write = fs.writeSync;
  let first;
  fs.writeSync = (fd, data, ...args) => {
    if (fd === 3 && typeof data === "string") {
      const record = JSON.parse(data);
      if (mode === "missing" && record.phase === "end") return Buffer.byteLength(data);
      if (record.type === "live_response_headers") {
        first ??= data;
        if (mode === "stale") data = first;
        if (mode === "misnumbered") data = JSON.stringify({ ...record, dispatch: 1 }) + "\n";
      }
    }
    return write(fd, data, ...args);
  };
  syncBuiltinESMExports();
}

export function createTinfoilProvider({ route, requiredGeneration, policy } = {}) {
  if (process.env.PROBE_AUTO && (route || requiredGeneration || policy || process.env.PI_TEE_POLICY !== process.env.PROBE_AUTO))
    throw Error("unexpected pin or policy change");
  policy ??= process.env.PI_TEE_POLICY;
  const id = !child ? "fixture" : mode === "drift" ? "fixture-longer" : ["fallback", "display"].includes(mode) ? "unrelated" : "fixture";
  const model = { id, name: mode === "display" ? "fixture" : id, provider: "tinfoil", api: "openai-completions", baseUrl: "https://test.invalid/v1",
    input: ["text"], reasoning: true, contextWindow: 8192, maxTokens: 2048, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
  const security = { route: "tinfoil-" + (route ?? "direct"), workerGeneration: requiredGeneration, provider: "Tinfoil", cpuVerified: true,
    code: 1, host: 1, gpu: 1, egress: 2, build: 3, review: 3, observed: route === "gateway" ? ["unattested billing gateway"] : [] };
  let sends = 0;
  async function fetch(_input, init) {
    fs.appendFileSync(process.env.PROBE_COUNTER, "1");
    if (new Headers(init.headers).get("authorization") !== "Bearer synthetic-offline") throw Error("Wrong test store");
    if (mode === "http-412") throw upstreamFailure("TEE_RESPONSE_REJECTED", 412);
    const request = JSON.parse(init.body);
    const first = ++sends === 1;
    const tool = first ? mode === "unsolicited" || !!request.tools?.length : mode === "excess" && sends === 2;
    const call = index => ({ index, id: "call" + index, type: "function", function: {
      name: mode === "wrong" ? "unregistered" : "synthetic_echo",
      arguments: JSON.stringify({ value: mode === "failed" ? "PRIVATE_FIXTURE" : "pi-tee-π" }),
    } });
    const delta = tool ? { tool_calls: mode === "multiple" ? [call(0), call(1)] : [call(0)] }
      : !first ? { content: "PI_TEE_TOOL_OK" } : process.env.PI_TEE_LIVE_THINKING === "1"
        ? { reasoning_content: "PRIVATE_FIXTURE", content: "323" } : { content: "PI_TEE_OK" };
    const frame = { id: "PRIVATE_FIXTURE", model: id, choices: [{ index: 0, delta, finish_reason: tool ? "tool_calls" : "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 4, total_tokens: 14 } };
    return new Response("data: " + JSON.stringify(frame) + "\n\ndata: [DONE]\n\n", { headers: { "content-type": "text/event-stream" } });
  }
  return createTeeProvider({ id: model.provider, name: "Synthetic", apiKeyEnv: "TINFOIL_API_KEY", baseUrl: model.baseUrl, policy,
    assumptions: [], catalogFetch: async () => Response.json({}), parseCatalog: () => [model], openSdkTransport: offline,
    routes: [{ id: security.route, potential: security, openSession: async () => {
      if (mode === "http-429") throw upstreamFailure("TEE_ATTESTATION_REJECTED", 429, "evidence");
      return { security, transport: { fetch } };
    } }] });
}
