// Loaded as an extension by the real locked CLI, never as a standalone host.
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { parsePolicy } from "pi-tee-core";
import { createTinfoilProvider } from "../../packages/tinfoil/dist/index.js";
import { appraiseGatewayCandidates, openRatedGatewayTransport } from "../../packages/tinfoil/dist/gateway.js";
import { finalComparison, sealMetadata } from "./tinfoil-seal.js";

export default async function hosted(pi: ExtensionAPI) {
  await sealMetadata(true);
  await finalComparison(true);
  const policy = "public-builds,egress=metadata,appraisal=reuse";
  const app = createTinfoilProvider({ route: "gateway", requiredGeneration: "v3", policy });
  await app.initializeCatalog();
  const model = app.provider.getModels()[0]!;
  const context = normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] });
  for (const api of ["streamSimple", "stream"] as const) {
    const result = await app.provider[api](model, context, { apiKey: "synthetic", maxRetries: 5 }).result();
    assert.equal(result.stopReason, "stop");
    const picked = app.getReport().routeDecisions!.find(d => d.picked)!;
    assert.equal(picked.route, "tinfoil-gateway");
    assert.equal(picked.security?.workerGeneration, "v3");
    assert.equal(picked.security?.requiresLocalGpuAppraisal, true);
    assert.doesNotMatch(picked.security!.observed.join(" "), /Reused|unless appraisal=reuse/);
  }
  const signal = AbortSignal.timeout(30000);
  const sample = await openRatedGatewayTransport(signal, model.id, parsePolicy());
  const request = { method: "POST", body: JSON.stringify({ model: model.id, messages: [] }) };
  await assert.rejects(sample.transport.fetch(sample.transport.baseUrl + "/chat/completions", request), /TEE_REQUEST_REJECTED/);

  const candidate = async () => (await appraiseGatewayCandidates(signal, model.id, parsePolicy(), undefined, { dispatch: true }))[0]!;
  const pending = await candidate();
  const transport = await (await candidate()).openTransport();
  const drift = registerHooks({ resolve(id, ctx, next) {
    if (id === "@earendil-works/pi-coding-agent")
      return { url: new URL("../../packages/core/dist/index.js", import.meta.url).href, shortCircuit: true };
    return next(id, ctx);
  } });
  try {
    await assert.rejects(pending.openTransport(), /TEE_V3_QUALIFICATION_PENDING/);
    await assert.rejects(transport.fetch(transport.baseUrl + "/chat/completions", request), /TEE_V3_QUALIFICATION_PENDING/);
  } finally { drift.deregister(); }
  pi.registerProvider(app.provider);
}
