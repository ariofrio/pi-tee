import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { collateralOracle, RIM_LAYOUT_CODES } from "./research/nvidia-collateral.js";
import { CERTIFICATE_CHAINS, checkGpuAppraisal, GPU_POLICIES } from "../packages/core/src/gpu-appraisal.js";
import { acceptedProbe, changedMode, freshGpuEvidence, GpuEvidenceUnavailable, nearDirectSource, nearGatewaySource, tinfoilGemmaSource, type GpuEvidence, type GpuFixture } from "./research/nvidia-evidence.js";
import { runNvidiaVerifier } from "../packages/core/src/nvidia-verifier.js";

// GPU verifier seam only: no CPU/workload appraisal, credentials or inference.
// Evidence comes from the first source that answers a fresh challenge with
// reports the shared GPU policy could admit: one Hopper GPU from a public
// Tinfoil Gemma worker, then a NEAR model CVM via the gateway or (last)
// Direct. A complete lack of evidence fails this live check rather
// than skipping it, and is reported apart from a verifier failure.
async function fixture(): Promise<GpuFixture> {
  if (process.env.PI_TEE_NVIDIA_TEST_EVIDENCE) {
    const { nonce, evidence } = JSON.parse(await readFile(process.env.PI_TEE_NVIDIA_TEST_EVIDENCE, "utf8"));
    return { source: "file", nonce, evidence: Array.isArray(evidence) ? evidence : [evidence] };
  }
  return freshGpuEvidence([tinfoilGemmaSource(), nearGatewaySource(), nearDirectSource()], AbortSignal.timeout(270000));
}
function changedCertificate(evidence: GpuEvidence) {
  let changed = false;
  const pem = Buffer.from(evidence.certificate, "base64").toString("utf8");
  const certificate = pem.replace(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----/, (_match: string, encoded: string) => {
    const der = Buffer.from(encoded, "base64");
    assert.ok(der.length > 100);
    der[der.length - 1]! ^= 1;
    changed = true;
    return `-----BEGIN CERTIFICATE-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----`;
  });
  assert.equal(changed, true);
  return { ...evidence, certificate: Buffer.from(certificate).toString("base64") };
}
// A loopback HTTP proxy that refuses and counts every request routed to it.
async function refusingProxy() {
  let requests = 0;
  const server = createServer((_request, response) => { requests++; response.writeHead(502); response.end(); });
  server.on("connect", (_request, socket) => { requests++; socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"); });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return { url: `http://127.0.0.1:${address.port}`, requests: () => requests, close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); }) };
}
let phase = "fixture", source = "";
async function attest(evidence: GpuEvidence[], nonce: string, collateralOrigin?: string) {
  const checked = await runNvidiaVerifier({ evidence, nonce, signal: AbortSignal.timeout(120000), collateralOrigin });
  let result: any;
  try { result = JSON.parse(checked.stdout); } catch { result = {}; }
  return { ...checked, result };
}
try {
  const { nonce, evidence: reports, source: name } = await fixture();
  source = name;
  console.log(JSON.stringify({ case: "fixture", source, gpus: reports.length }));
  if (process.argv.includes("--save-evidence")) {
    await mkdir(".scratch/work/nvidia-diagnostics", { recursive: true, mode: 0o700 });
    await writeFile(".scratch/work/nvidia-diagnostics/fixture.json", JSON.stringify({ nonce, evidence: reports }), { mode: 0o600 });
  }

  phase = "authentic";
  const baseline = await attest(reports, nonce);
  checkGpuAppraisal(GPU_POLICIES, baseline, reports, nonce, reports.length);
  const reference = baseline.result.claims[0], evidence = reports[0]!;
  const accepted = (result: unknown, challenge: string, item: GpuEvidence) => acceptedProbe(result, challenge, item, reference, reports.length);
  const damaged = structuredClone(evidence), bytes = Buffer.from(damaged.evidence, "base64");
  bytes[bytes.length - 1]! ^= 1; damaged.evidence = bytes.toString("base64");
  for (const [label, raw, challenge, expectedCode] of [
    ["authentic", evidence, nonce, 0], ["wrong-nonce", evidence, "00".repeat(32), 504],
    ["report-signature", damaged, nonce, 508], ["signed-mode", changedMode(evidence), nonce, 508], ["certificate-signature", changedCertificate(evidence), nonce, 802],
  ] as const) {
    phase = label;
    const { code, result } = label === "authentic" && reports.length === 1 ? baseline : await attest([raw], challenge);
    assert.equal(result.result_code, expectedCode);
    assert.equal(code === 0, expectedCode === 0);
    assert.equal(accepted(result, challenge, raw), expectedCode === 0);
    console.log(JSON.stringify({ case: label, accepted: expectedCode === 0, resultCode: result.result_code, inferenceRequests: 0, cpuVerified: false, workloadQualified: false }));
  }
  if (process.argv.includes("--collateral")) {
    const expectedCodes = { "rim-signature": 105, "ocsp-signature": 12, ...RIM_LAYOUT_CODES };
    for (const mode of ["authentic", ...Object.keys(expectedCodes) as (keyof typeof expectedCodes)[]] as const) {
      phase = `collateral-${mode}`;
      const oracle = await collateralOracle(mode);
      try {
        const { code, result } = await attest([evidence], nonce, oracle.origin);
        const observations = oracle.observations();
        assert.equal(observations.failures, 0); assert.ok(observations.deliveries > 0);
        if (mode === "authentic") {
          assert.equal(code, 0); assert.equal(accepted(result, nonce, evidence), true); assert.equal(observations.mutations, 0);
        } else {
          assert.notEqual(code, 0); assert.equal(accepted(result, nonce, evidence), false); assert.ok(observations.mutations > 0);
          assert.equal(result.result_code, expectedCodes[mode]);
          if (mode === "ocsp-signature") {
            assert.ok(result.claims?.some((claim: any) => CERTIFICATE_CHAINS.some(name => claim[name]?.["x-nvidia-cert-ocsp-response-valid"] === false)));
          }
        }
        console.log(JSON.stringify({ case: phase, accepted: mode === "authentic", resultCode: result.result_code, ...observations, inferenceRequests: 0, cpuVerified: false, workloadQualified: false }));
      } finally { await oracle.close(); }
    }
    // Node must not route the bridge through proxy settings, which it reads at
    // startup. Bun applies HTTP(S)_PROXY to fetch; its TLS still ends at NVIDIA.
    phase = "collateral-proxy-environment";
    if (process.versions.bun) console.log(JSON.stringify({ case: phase, skipped: "Bun applies proxy variables to fetch" }));
    else {
      const [oracle, proxy] = await Promise.all([collateralOracle("authentic"), refusingProxy()]);
      try {
        const child = spawn(process.execPath, [...process.execArgv, "scripts/research/nvidia-verifier-child.ts"], {
          env: { ...process.env, NODE_USE_ENV_PROXY: "1", HTTP_PROXY: proxy.url, HTTPS_PROXY: proxy.url, NO_PROXY: "" }, stdio: ["pipe", "pipe", "ignore"],
        });
        child.stdin.end(JSON.stringify({ evidence, nonce, collateralOrigin: oracle.origin }));
        let stdout = "";
        for await (const chunk of child.stdout) stdout += chunk;
        let result: any;
        try { result = JSON.parse(stdout); } catch { result = {}; }
        assert.equal(proxy.requests(), 0); assert.equal(accepted(result, nonce, evidence), true);
        console.log(JSON.stringify({ case: phase, accepted: true, resultCode: result.result_code, proxyRequests: proxy.requests(), ...oracle.observations(), inferenceRequests: 0 }));
      } finally { await Promise.all([oracle.close(), proxy.close()]); }
    }
  }
} catch (error) {
  if (error instanceof GpuEvidenceUnavailable) {
    console.error(`${error.message}. The NVIDIA verifier did not run. No inference was sent.`);
    process.exitCode = 2;
  } else {
    console.error(`NVIDIA verifier check failed at ${phase}${source ? ` on evidence from ${source}` : ""}. No inference was sent.`);
    process.exitCode = 1;
  }
}
