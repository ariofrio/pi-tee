import assert from "node:assert/strict";
import { Identity } from "ehbp";
import { CipherSuite, KDF_HKDF_SHA256, AEAD_AES_256_GCM } from "hpke";
import { KEM_DHKEM_X25519_HKDF_SHA256 } from "@panva/hpke-noble";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { createTeeProvider, parsePolicy, TeeError } from "pi-tee-core";
import { replicaPicker } from "../../packages/tinfoil/dist/replica.js";
import { collectPublicWorkers, deferWorker, type WorkerSelection } from "../../packages/tinfoil/dist/public-session.js";
import { openEncryptedGatewayTransport, openEncryptedWorkerTransport } from "../../packages/tinfoil/dist/direct.js";
import { appraiseWorker } from "../../packages/tinfoil/dist/worker-appraisal.js";

const suite = () => new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_256_GCM);
export const model = "inkling-2-small";
export const policy = parsePolicy("public-builds,egress=metadata");
export const project = "tinfoil-inference/" + model;
export const endpoint = "https://inference-gateway.tinfoil.sh/replica-attestation";
export const digest = "a".repeat(64);
export const envelope = (nonce: string) => ({ format: "https://tinfoil.sh/predicate/attestation/v3",
  collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3", challenge: { nonce } });
export const headers = (label: string) => ({ "x-tinfoil-seal": label, "x-tinfoil-project": project });
export const keys = (host: 1 | 2 = 1, hpke = digest) => ({
  tls: digest, hpke, security: { route: "tinfoil-gateway", provider: "Tinfoil", workerGeneration: "v3" as const,
    cpuVerified: true, code: 1 as const, host, gpu: 1 as const, egress: 2 as const, build: 3 as const, review: 3 as const, observed: [] },
  publicBuild: { platform: "tdx" as const, gpus: 1, checkedAt: Date.now(), expiresAt: Date.now() + 60000,
    workloadDigest: digest, platformDigest: digest, cvmManifestDigest: digest, imageDigest: digest, configDigest: digest },
});
type Picker = ReturnType<typeof replicaPicker>;
export const collect = (picker: Picker, selection: WorkerSelection = { dispatch: false }, signal = AbortSignal.timeout(10000),
  settings = policy) => collectPublicWorkers(model, signal, { ...selection, discover: async () => picker,
    reachable: async () => assert.fail("no DNS"), appraise: async () => assert.fail("no host relay") }, settings, "tinfoil-gateway");

export function sequence(verify: (i: number) => ReturnType<typeof keys> | Promise<ReturnType<typeof keys>>) {
  let n = 0;
  return replicaPicker(model, async () => verify(n), async input =>
    Response.json(envelope(new URL(String(input)).searchParams.get("nonce")!), { headers: headers("private-" + ++n) }));
}

export async function finalComparison(hosted: boolean) {
  const original = Date.now;
  const identities = await Promise.all([Identity.generate(), Identity.generate()]);
  const hpke = await Promise.all(identities.map(identity => identity.getPublicKeyHex()));
  const entry = { id: model, name: model, provider: "test", api: "openai-completions" as const, baseUrl: "https://test.invalid/v1",
    reasoning: false, input: ["text" as const], contextWindow: 8192, maxTokens: 512,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
  for (const mode of ["strongest", "runner-up", "expired", "abort"]) {
    let now = original();
    Date.now = () => now;
    try {
      const sent: string[] = [], opened: string[] = [];
      const caller = new AbortController();
      const wire: typeof fetch = async input => {
        const request = new Request(input);
        sent.push(request.headers.get("x-tinfoil-seal")!);
        assert.equal(request.headers.get("authorization"), "Bearer synthetic-key");
        assert.equal(request.headers.get("x-tinfoil-model"), model);
        const intended = mode === "strongest" ? 1 : 0;
        // The response is terminal even though there is another eligible key.
        const enc = Buffer.from(request.headers.get("ehbp-encapsulated-key")!, "hex");
        const body = new Uint8Array(await request.arrayBuffer()).subarray(4);
        const recipient = (i: number) => suite().SetupRecipient(identities[i]!.getPrivateKey(), enc, { info: new TextEncoder().encode("ehbp request") });
        await assert.rejects((await recipient(1 - intended)).Open(body));
        const decrypted = JSON.parse(new TextDecoder().decode(await (await recipient(intended)).Open(body)));
        assert.equal(decrypted.model, model);
        return new Response(null, { status: 412, headers: headers("new-label") });
      };
      const potential = keys().security;
      const provider = createTeeProvider({ id: "test", name: "Test", baseUrl: entry.baseUrl, apiKeyEnv: "TEST",
        policy: "public-builds-trust-host,egress=metadata", parseCatalog: () => [entry], catalogFetch: async () => Response.json({}),
        assumptions: [], openSdkTransport: async () => { throw Error(); },
        routes: [{ id: potential.route, potential, openSession: async () => { throw Error(); },
          appraiseCandidates: async request => {
            assert.ok(!("apiKey" in request));
            const workers = await collect(sequence(i => {
              const result = keys(i === 1 ? 2 : 1, hpke[i - 1]);
              if (i === 2) result.publicBuild.expiresAt = now + 10000;
              return result;
            }), undefined, request.signal, request.policy);
            return workers.map(worker => deferWorker(request.signal, worker, worker.keys.security, model, "gateway", digest, () => {
              opened.push(worker.replica!.seal);
              return openEncryptedGatewayTransport(request.signal, worker.replica!, worker.keys, model, worker.keys.publicBuild.expiresAt, wire);
            }));
          } }, { id: "tinfoil-direct", potential: { ...potential, route: "tinfoil-direct" }, openSession: async () => {
            if (mode === "abort") caller.abort();
            now += mode === "expired" ? 60000 : mode === "runner-up" ? 10000 : 0;
            throw new TeeError("TEE_ATTESTATION_REJECTED");
          } }],
      });
      await provider.initializeCatalog();
      const result = await provider.provider.streamSimple(entry, normalizeContext({ messages: [{ role: "user", content: "synthetic", timestamp: 1 }] }),
        { signal: caller.signal, apiKey: "synthetic-key", maxRetries: 5 }).result();
      const winner = mode === "strongest" ? ["private-2"] : mode === "runner-up" ? ["private-1"] : [];
      assert.deepEqual(opened, winner, "open " + result.errorMessage);
      assert.deepEqual(sent, hosted ? winner : [], "send " + result.errorMessage);
      if (hosted && winner.length) assert.equal(result.errorMessage, "TEE_RESPONSE_REJECTED");
      assert.ok(!JSON.stringify(provider.getReport()).includes("private-"));
    } finally { Date.now = original; }
  }
}

export async function sealMetadata(hosted: boolean) {
  const worker = await Identity.generate();
  const key = { hpke: await worker.getPublicKeyHex(), tls: digest };
  let sends = 0;
  const wire: typeof fetch = async input => {
    sends++;
    const request = new Request(input);
    assert.equal(request.url, "https://inference-gateway.tinfoil.sh/v1/chat/completions");
    assert.equal(request.headers.get("x-tinfoil-seal"), "opaque-a");
    assert.equal(request.headers.get("x-tinfoil-model"), model);
    assert.equal(request.headers.get("x-tinfoil-enclave-url"), "https://opaque-a");
    return new Response(null, { status: 412, headers: headers("other") });
  };
  const signal = AbortSignal.timeout(10000);
  const replica = { seal: "opaque-a", model };
  await assert.rejects(appraiseWorker({ model, host: replica.seal, signal, evidenceFetch: wire }), /TEE_REQUEST_REJECTED/);
  await assert.rejects(openEncryptedWorkerTransport(signal, replica.seal, key, Date.now() + 60000, undefined, wire), /TEE_REQUEST_REJECTED/);
  for (const target of [replica.seal, { ...replica, model: "other" }, { ...replica, seal: "a\r\nheader" }])
    await assert.rejects(openEncryptedGatewayTransport(signal, target, key, model, Date.now() + 60000, wire), /TEE_REQUEST_REJECTED/);
  const open = () => openEncryptedGatewayTransport(signal, replica, key, model, Date.now() + 60000, wire);
  const send = (transport: Awaited<ReturnType<typeof open>>, id = model) => transport.fetch(transport.baseUrl + "/chat/completions",
    { method: "POST", body: JSON.stringify({ model: id, messages: [] }) });
  if (!hosted) {
    await assert.rejects(open(), /TEE_V3_QUALIFICATION_PENDING/);
    assert.equal(sends, 0);
    return;
  }
  await assert.rejects(send(await open(), "other"), /TEE_REQUEST_REJECTED/);
  const transport = await open();
  await assert.rejects(send(transport), /TEE_RESPONSE_REJECTED/);
  await assert.rejects(send(transport), /TEE_REQUEST_REJECTED/);
  assert.equal(sends, 1);
}
