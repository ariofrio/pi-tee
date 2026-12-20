// Only the external WASM verdicts, public delivery and encrypted wire are synthetic.
import { createCipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { Identity } from "ehbp";
import { CipherSuite, KDF_HKDF_SHA256, AEAD_AES_256_GCM } from "hpke";
import { KEM_DHKEM_X25519_HKDF_SHA256 } from "@panva/hpke-noble";
import { claim, report, verdict } from "../gpu-fixture.js";
export * from "pi-tee-core";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const manifest = JSON.stringify({ config: { digest: "sha256:" + sha("config") } });
const commit = "a".repeat(40);
const section = (items: unknown[]) => Buffer.from(JSON.stringify({ items })).toString("base64");
const target = await Identity.generate();
const hpke = await target.getPublicKeyHex();
export const calls = { nonces: [] as string[], checks: [] as boolean[], sends: [] as string[], unexpected: 0 };
export const levels: string[] = [];
let level = "", model = "";

export async function delivery(input: RequestInfo | URL, init?: RequestInit) {
  const request = new Request(input, init);
  const url = new URL(request.url), path = url.pathname;
  if (request.method !== "GET" || (request.headers.has("authorization") && url.host !== "ghcr.io")) calls.unexpected++;
  if (path === "/catalog") return Response.json(Object.fromEntries(["inkling-2-small", "kimi-k3-1-pro",
    "gpt-oss-safeguard-120b", "llama3-3-70b", "glm-5-3", "gpt-oss-120b"].map(id =>
      [id, { repo: "", project: "tinfoil-inference/" + id, hosts: ["worker-inf1.tinfoil.containers.tinfoil.dev"] }])));
  if (path === "/replica-attestation") {
    level = levels.shift() ?? "ok";
    model = request.headers.get("x-tinfoil-model")!;
    const nonce = url.searchParams.get("nonce")!;
    calls.nonces.push(nonce);
    return Response.json({ format: "https://tinfoil.sh/predicate/attestation/v3", challenge: { nonce },
      collateral_format: "https://tinfoil.sh/predicate/attestation-collaterals/v3",
      device_evidence: section([{ id: "gpu0", vendor: "nvidia", kind: "gpu", format: "https://tinfoil.sh/format/nvidia-gpu-evidence/v1",
        evidence: { arch: "BLACKWELL", nonce, evidence: report(0) } }]),
      crypto_material: section([{ id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: sha("tls") },
        { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: hpke }]),
    }, { headers: { "x-tinfoil-project": "tinfoil-inference/" + model, "x-tinfoil-seal": "fixture-" + calls.nonces.length } });
  }
  if (url.hostname === "raw.githubusercontent.com") return new Response("config");
  if (path.includes("/git/commits/")) return Response.json({ tree: { sha: commit } });
  if (path.includes("/git/trees/") || path.includes("/attestations/")) return Response.json({});
  if (path.endsWith("/tags")) return Response.json([{ name: "v1.2.3", commit: { sha: commit } }]);
  if (path === "/token") return Response.json({ token: "synthetic" });
  if (path.includes("/manifests/")) return new Response(manifest);
  if (path.includes("/blobs/")) return new Response("config");
  if (path.endsWith(".vmlinuz")) return new Response("kernel");
  if (path.endsWith(".igvm")) return new Response("image");
  calls.unexpected++;
  throw Error("unexpected network");
}

export async function runWorkerV3Helper(text: string, inspect: boolean) {
  const input = JSON.parse(text);
  if (input.model !== model || input.nonce !== calls.nonces.at(-1)) throw Error();
  if (inspect) calls.checks.push(input.allowOutdated);
  if (level === "config") return { code: 1, stdout: "TEE_RUNTIME_CONFIG_REJECTED" };
  if (level === "h2" && !input.allowOutdated) return { code: 1, stdout: "TEE_CPU_POLICY_REJECTED" };
  return { code: 0, stdout: JSON.stringify({ model, platform: "tdx", machinePolicy: "tdx-test-prod", variant: "",
    guestTag: "v1.2.3+gpu", kernelDigest: sha("kernel"), igvmDigest: sha("image"), platformDigest: sha("platform"),
    manifestDigest: sha("manifest"), engineCommit: commit, guestCommit: commit, sourceCommit: commit,
    imageDigest: sha(manifest), configDigest: sha("config"), gpus: 1, hostLevel: level === "h2" ? 2 : 1,
    expiresAt: new Date(Date.now() + 30000).toISOString() }) };
}

export async function runNvidiaVerifier({ nonce }: { nonce: string }) {
  return verdict([{ ...claim(0), eat_nonce: nonce, secboot: level !== "g3",
    ...(level === "g2" ? { "x-nvidia-gpu-driver-version": "500.10.10" } : {}) }]);
}

export function webPkiTlsFetch() {
  return async (request: Request) => {
    calls.sends.push(model);
    if (request.headers.get("x-tinfoil-seal") !== "fixture-" + calls.nonces.length ||
        request.headers.get("x-tinfoil-model") !== model) throw Error();
    const enc = Buffer.from(request.headers.get("ehbp-encapsulated-key")!, "hex");
    const recipient = await new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_256_GCM)
      .SetupRecipient(target.getPrivateKey(), enc, { info: new TextEncoder().encode("ehbp request") });
    await recipient.Open(new Uint8Array(await request.arrayBuffer()).subarray(4));
    if (level === "412") return new Response(null, { status: 412 });
    const exported = Buffer.from(await recipient.Export(new TextEncoder().encode("ehbp response"), 32));
    const nonce = randomBytes(32), salt = Buffer.concat([enc, nonce]);
    const cipher = createCipheriv("aes-256-gcm", Buffer.from(hkdfSync("sha256", exported, salt, "key", 32)),
      Buffer.from(hkdfSync("sha256", exported, salt, "nonce", 12)));
    const data = { id: "r", object: "chat.completion.chunk", created: 1, model,
      choices: [{ index: 0, delta: { content: "PI_TEE_OK" }, finish_reason: "stop" }],
      usage: { prompt_tokens: 8, completion_tokens: 2, total_tokens: 10 } };
    const bytes = Buffer.concat([cipher.update("data: " + JSON.stringify(data) + "\n\ndata: [DONE]\n\n"), cipher.final(), cipher.getAuthTag()]);
    const frame = Buffer.concat([Buffer.alloc(4), bytes]);
    frame.writeUInt32BE(bytes.length);
    return new Response(frame, { headers: { "content-type": "text/event-stream", "ehbp-response-nonce": nonce.toString("hex") } });
  };
}
