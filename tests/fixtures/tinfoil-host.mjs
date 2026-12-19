// Preload only in isolated CLI tests. Pi may replace fetch during setup.
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { Socket } from "node:net";
// The bundled CLI runs natively, without a TS transpiler on its loader path.
registerHooks({ resolve(id, ctx, next) {
  if (id === "../gpu-fixture.js" && ctx.parentURL?.endsWith("/tinfoil-qualified.ts"))
    return { url: new URL("../gpu-fixture.ts", import.meta.url).href, shortCircuit: true };
  return next(id, ctx);
} });
const { calls, delivery, levels } = await import("./tinfoil-qualified.ts");

Socket.prototype.connect = () => { throw Error("network forbidden"); };
const id = process.env.PI_TEE_LIVE_STAGE ? process.env.TEST_REPLACEMENT ?? process.env.TEST_MODEL : process.env.TEST_MODEL;
levels.push(process.env.TEST_RESULT);
const fetch = async (input, init) => {
  if (new URL(new Request(input, init).url).pathname !== "/v1/models") return delivery(input, init);
  appendFileSync(process.env.TEST_COUNTER, "catalog\n");
  return Response.json({ data: [{ id, name: process.env.TEST_MODEL, type: "chat", tool_calling: true, endpoints: ["/v1/chat/completions"],
    context_window: 8192, pricing: { inputTokenPricePer1M: 1, outputTokenPricePer1M: 2 } }] });
};
Object.defineProperty(globalThis, "fetch", { configurable: true, get: () => fetch, set() {} });
registerHooks({ resolve(id, ctx, next) {
  const parent = ctx.parentURL ?? "";
  if ((id === "pi-tee-core" && /\/(worker-appraisal|direct)\.js$/.test(parent)) ||
      (id === "./wasm-verifiers.js" && parent.endsWith("/v3-artifacts.js")))
    return { url: new URL("./tinfoil-qualified.ts", import.meta.url).href, shortCircuit: true };
  return next(id, ctx);
} });
process.on("exit", () => appendFileSync(process.env.TEST_COUNTER,
  [calls.nonces.length, calls.checks.length, calls.sends.length, calls.unexpected].join(" ") + "\n"));
