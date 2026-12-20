import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeContext } from "@earendil-works/pi-ai/compat";
import { openAICompletionsApi } from "@earendil-works/pi-ai/compat";
import {
  privatemodeCatalog,
  SHIPPED_CATALOG,
} from "../packages/privatemode/src/catalog.js";
import { createPinnedManifestPolicy, MANIFEST_SHA256, shippedManifestPolicy } from "../packages/privatemode/src/manifest.js";
import { deriveSecurity, canAppraise } from "pi-tee-core";
import { MESH_CHECKS } from "../packages/privatemode/src/transport.js";
import { decodeCoordinatorResponse } from "../packages/privatemode/src/evidence.js";

test("mesh requires the authenticated coordinator and all pins without inheriting component floors", () => {
  const identity = { provider: "test", route: "mesh", observed: [] };
  assert.equal(canAppraise(MESH_CHECKS, "trust-provider-and-host,code=fixed-private"), true);
  assert.equal(canAppraise(MESH_CHECKS, "trust-provider-and-host,host=current"), false);
  assert.throws(() => deriveSecurity(MESH_CHECKS, identity, { hosts: "authenticated-coordinator", verified: [] }));
  assert.throws(() => deriveSecurity(MESH_CHECKS, identity, { hosts: [1], verified: ["fixedRecipients"] }));
  const security = deriveSecurity(MESH_CHECKS, identity, { hosts: "authenticated-coordinator", verified: ["fixedRecipients"], coordinatorFloors: true });
  assert.deepEqual([security.code, security.host, security.gpu, security.egress], [2, 3, 3, 3]);
  assert.equal(security.evidence?.componentFloors, "verified");
  assert.equal(security.evidence?.servingFreshness, "unsupported");
});

test("the diagnostic decoder and Go verifier cannot select different case-aliased attestation fields", () => {
  const doc = {
    version: "fixture",
    raw_attestation_doc: "",
    attestation_type: [1, 3, 9901, 2, 1],
    manifests: [],
    policies: [],
    root_ca: "",
    mesh_ca: "",
  };
  const wrap = (value: object) => ({
    AttestationDoc: Buffer.from(JSON.stringify(value)).toString("base64"),
  });
  assert.deepEqual(decodeCoordinatorResponse(wrap(doc)), doc);
  assert.throws(
    () =>
      decodeCoordinatorResponse({
        ...wrap(doc),
        attestationdoc: wrap(doc).AttestationDoc,
      }),
    /TEE_ATTESTATION_REJECTED/,
  );
  assert.throws(
    () =>
      decodeCoordinatorResponse(
        wrap({ ...doc, RAW_ATTESTATION_DOC: "shadowed" }),
      ),
    /TEE_ATTESTATION_REJECTED/,
  );
  assert.throws(
    () => decodeCoordinatorResponse(wrap({ ...doc, Mesh_CA: "shadowed" })),
    /TEE_ATTESTATION_REJECTED/,
  );
});

test("native Pi reasoning-off selects the supported minimum effort instead of the server's default", async () => {
  for (const model of privatemodeCatalog(SHIPPED_CATALOG)) {
    let effort: unknown;
    await openAICompletionsApi()
      .streamSimple(
        model,
        normalizeContext({
          messages: [{ role: "user", content: "synthetic", timestamp: 1 }],
        }),
        {
          apiKey: "fixture-key",
          reasoning: undefined,
          fetch: async (input, init) => {
            effort = (
              (await new Request(input, init).json()) as Record<string, unknown>
            ).reasoning_effort;
            return new Response(
              'data: {"id":"fixture","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
              { headers: { "content-type": "text/event-stream" } },
            );
          },
        },
      )
      .result();
    assert.equal(effort, "low", model.id);
  }
});

test("manifest admission holds an exact immutable pin and refuses a changed digest", async () => {
  const bytes = new TextEncoder().encode('{"Policies":{}}');
  const policy = createPinnedManifestPolicy(
    bytes,
    "ad420d1653bc336a925f43068d0b50d237b44ccbc16ebfa8a5fc43756d50ed7d",
    "fixture",
  );
  const first = await policy.admit(AbortSignal.timeout(1000));
  assert.deepEqual(first.bytes, bytes);
  bytes[0] = 0;
  first.bytes[0] = 0;
  assert.equal((await policy.admit(AbortSignal.timeout(1000))).bytes[0], 123);
  assert.throws(
    () =>
      createPinnedManifestPolicy(new Uint8Array(1), first.sha256, "fixture"),
    /TEE_WORKLOAD_PIN_REJECTED/,
  );
});

test("the opt-in shipped hard pin is the v1.68.0 manifest", async () => {
  assert.equal(MANIFEST_SHA256, "3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587");
  const shipped = await shippedManifestPolicy.admit(AbortSignal.timeout(1000));
  assert.equal(shipped.sha256, MANIFEST_SHA256);
  assert.equal(shipped.source, "pi-tee:privatemode/v1.68.0");
});

import {
  guardPrivatemodeWire,
  ENCRYPTED_BODY,
} from "../packages/privatemode/src/wire.js";
test("unattested gateway never accepts a plaintext content body, downgrade or rerouted model", () => {
  const headers = {
    authorization: "Bearer fixture-key",
    "content-type": "application/json",
  };
  const request = (url: string, extra = {}) =>
    new Request(url, {
      method: "POST",
      headers: { ...headers, ...extra },
      body: '{"messages":[{"content":"private prompt"}]}',
    });
  assert.throws(
    () =>
      guardPrivatemodeWire(
        request("https://api.privatemode.ai/v1/chat/completions"),
        "gpt-oss-120b",
        "fixture-key",
        true,
      ),
    /TEE_REQUEST_REJECTED/,
  );
  assert.throws(
    () =>
      guardPrivatemodeWire(
        request("http://api.privatemode.ai/v1/chat/completions"),
        "gpt-oss-120b",
        "fixture-key",
        true,
      ),
    /TEE_REQUEST_REJECTED/,
  );
  assert.throws(
    () =>
      guardPrivatemodeWire(
        request("https://api.privatemode.ai/v1/chat/completions", {
          "content-type": ENCRYPTED_BODY,
          "privatemode-target-model": "other",
          "privatemode-oae-request-header": ":AAAA:",
        }),
        "gpt-oss-120b",
        "fixture-key",
        true,
      ),
    /TEE_REQUEST_REJECTED/,
  );
});

import { createPrivatemodeProvider } from "../packages/privatemode/src/index.js";
test("only policies admitting A2/H3/G3/X3 expose the versioned tool-chat catalog; stricter dispatch never bootstraps", async () => {
  for (const policy of [
    "public-builds,egress=metadata",
    "public-builds-trust-host",
    "trust-provider",
    "trust-provider-and-host,host=current",
    "trust-provider-and-host,code=fixed-private,host=outdated-firmware",
    "trust-provider-and-host,code=fixed-private,host=outdated-firmware,gpu=gaps",
    "trust-provider-and-host,code=fixed-private",
  ]) {
    let requests = 0;
    const adapter = createPrivatemodeProvider({
      policy,
      networkFetch: async () => {
        requests++;
        throw Error("network must not run");
      },
      recordAdmission: async () => undefined,
    });
    await adapter.initializeCatalog();
    const admitted = policy === "trust-provider-and-host,code=fixed-private";
    assert.equal(adapter.provider.getModels().length, admitted ? 3 : 0, policy);
    if (!admitted) {
      const result = await adapter.provider
        .streamSimple(
          { id: "gpt-oss-120b", provider: "privatemode" } as any,
          normalizeContext({ messages: [] }),
          { apiKey: "fixture-key" },
        )
        .result();
      assert.equal(result.stopReason, "error");
      assert.equal(requests, 0);
    }
  }
});
test("a manifest whose adoption record cannot be saved never sends credentials", async () => {
  let requests = 0;
  const adapter = createPrivatemodeProvider({
    policy: "trust-provider-and-host,code=fixed-private",
    manifestPolicy: shippedManifestPolicy,
    recordAdmission: async () => {
      throw Error("disk full");
    },
    networkFetch: async () => {
      requests++;
      throw Error("network");
    },
  });
  await adapter.initializeCatalog();
  const result = await adapter.provider
    .streamSimple(
      adapter.provider.getModels()[0]!,
      normalizeContext({ messages: [] }),
      { apiKey: "fixture-key" },
    )
    .result();
  assert.equal(result.stopReason, "error");
  assert.equal(requests, 0);
});
test("unverified Coordinator assertions and complete-looking GPU metadata cannot raise a route", async () => {
  const adapter = createPrivatemodeProvider({
    policy: "trust-provider-and-host,code=fixed-private",
    manifestPolicy: shippedManifestPolicy,
    recordAdmission: async () => undefined,
    networkFetch: async () =>
      Response.json({
        AttestationDoc: Buffer.from(
          JSON.stringify({ host: 1, gpu: 1, cpuVerified: true }),
        ).toString("base64"),
      }),
  });
  await adapter.initializeCatalog();
  const result = await adapter.provider
    .streamSimple(
      adapter.provider.getModels()[0]!,
      normalizeContext({
        messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }],
      }),
      { apiKey: "fixture-key" },
    )
    .result();
  assert.equal(result.stopReason, "error");
  assert.equal(adapter.getReport().routeDecisions?.[0]?.accepted, false);
});

import { formatProviderReport } from "../packages/core/src/status.js";
import { describeUpstream, TeeError } from "../packages/core/src/policy.js";
test("a rate-limited Coordinator attestation reports its status class, not the provider's message", async () => {
  const paths: string[] = [];
  const adapter = createPrivatemodeProvider({
    policy: "trust-provider-and-host,code=fixed-private",
    manifestPolicy: shippedManifestPolicy,
    recordAdmission: async () => undefined,
    networkFetch: async (input) => {
      paths.push(new URL(new Request(input).url).pathname);
      return new Response("exceeded the configured rate limit; synthetic prompt", { status: 429 });
    },
  });
  await adapter.initializeCatalog();
  const result = await adapter.provider
    .streamSimple(
      adapter.provider.getModels()[0]!,
      normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] }),
      { apiKey: "fixture-key" },
    )
    .result();
  assert.equal(result.errorMessage, "TEE_POLICY_ROUTE_REJECTED");
  assert.ok(paths.includes("/privatemode/v1/attest"));
  const text = formatProviderReport(adapter.getReport());
  assert.match(text, /TEE_ATTESTATION_REJECTED \(upstream: HTTP 429 rate-limited\)/);
  assert.match(text, /Request result: TEE_POLICY_ROUTE_REJECTED \(upstream: HTTP 429 rate-limited\)/);
  assert.ok(!text.includes("configured rate limit") && !text.includes("synthetic prompt"), text);
});

test("a Coordinator presenting a different manifest, policy closure or platform reports pi-tee's own rejection before key exchange", { timeout: 60000 }, async () => {
  const pinned = (await shippedManifestPolicy.admit(AbortSignal.timeout(1000))).bytes;
  const policies = Object.keys(JSON.parse(Buffer.from(pinned).toString()).Policies);
  const other = Buffer.from('{"Policies":{},"ReferenceValues":{},"SeedshareOwnerPubKeys":[]}');
  for (const [doc, expected] of [
    [{ manifests: [other.toString("base64")], policies: [], attestation_type: [1, 3, 9901, 2, 1] }, "TEE_WORKLOAD_PIN_REJECTED"],
    [{ manifests: [Buffer.from(pinned).toString("base64")], policies: [], attestation_type: [1, 3, 9901, 2, 1] }, "TEE_WORKLOAD_PIN_REJECTED"],
    [{ manifests: [Buffer.from(pinned).toString("base64")], policies, attestation_type: [1, 3, 9901, 2, 9] }, "TEE_CPU_POLICY_REJECTED"],
  ] as const) {
    const paths: string[] = [];
    const adapter = createPrivatemodeProvider({
      policy: "trust-provider-and-host,code=fixed-private",
      manifestPolicy: shippedManifestPolicy,
      recordAdmission: async () => undefined,
      networkFetch: async (input) => {
        const path = new URL(new Request(input).url).pathname;
        paths.push(path);
        if (path !== "/privatemode/v1/attest") return new Response("unexpected", { status: 500 });
        const attestation = { version: "fixture", raw_attestation_doc: "", root_ca: "", mesh_ca: "", ...doc };
        return Response.json({ AttestationDoc: Buffer.from(JSON.stringify(attestation)).toString("base64") });
      },
    });
    await adapter.initializeCatalog();
    const result = await adapter.provider
      .streamSimple(adapter.provider.getModels()[0]!, normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] }), { apiKey: "fixture-key" })
      .result();
    assert.equal(result.stopReason, "error");
    assert.deepEqual(paths, ["/privatemode/v1/attest"], expected);
    assert.match(formatProviderReport(adapter.getReport()), new RegExp(`${expected}[\\s\\S]*Request result: TEE_POLICY_ROUTE_REJECTED`), expected);
  }
});

import { Worker } from "node:worker_threads";
test("actual SDK encrypts every prompt/tool/reasoning content field and rejects plaintext response bytes", async () => {
  const sentinels = [
    "PRIVATE_USER_PROMPT",
    "PRIVATE_REASONING",
    "PRIVATE_TOOL_RESULT",
    "PRIVATE_TOOL_DESCRIPTION",
    "PRIVATE_TOOL_ARGUMENT",
  ];
  const worker = new Worker(
    new URL("./fixtures/privatemode-encryption-worker.mjs", import.meta.url),
    {
      workerData: {
        body: {
          model: "gpt-oss-120b",
          stream: true,
          messages: [
            { role: "user", content: sentinels[0] },
            {
              role: "assistant",
              content: "",
              reasoning_content: sentinels[1],
              tool_calls: [
                {
                  id: "c1",
                  type: "function",
                  function: {
                    name: "echo",
                    arguments: JSON.stringify({ value: sentinels[4] }),
                  },
                },
              ],
            },
            { role: "tool", tool_call_id: "c1", content: sentinels[2] },
          ],
          tools: [
            {
              type: "function",
              function: {
                name: "echo",
                description: sentinels[3],
                parameters: { type: "object" },
              },
            },
          ],
        },
      },
    },
  );
  const messages: any[] = [];
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(Error("fixture timeout")), 30000);
    worker.on("error", reject);
    worker.on("message", (m) => {
      messages.push(m);
      if (m.kind === "rejected" || m.kind === "accepted") {
        clearTimeout(timer);
        resolve();
      }
    });
  }).finally(() => worker.terminate());
  const wire = messages.find((m) => m.kind === "wire");
  assert.ok(wire);
  const headers = new Headers(wire.headers);
  assert.equal(headers.get("content-type"), ENCRYPTED_BODY);
  const across =
    JSON.stringify(wire.headers) + Buffer.from(wire.bytes).toString();
  for (const sentinel of sentinels)
    assert.equal(across.includes(sentinel), false);
  assert.equal(
    messages.some((m) => m.kind === "chunk"),
    false,
  );
  assert.equal(messages.at(-1).kind, "rejected");
});

import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { resolve } from "node:path";
import {
  manifestRecorder,
  createRecordedCdnManifestPolicy,
} from "../packages/privatemode/src/manifest.js";
test("explicit CDN admission records every adopted change before returning and fails closed on logging or redirects", async () => {
  const events: string[] = [];
  const shipped = Buffer.from((await shippedManifestPolicy.admit(AbortSignal.timeout(1000))).bytes).toString();
  let revision = 0;
  const policy = createRecordedCdnManifestPolicy({
    fetch: async (input, init) => {
      assert.equal(
        String(input),
        "https://cdn.confidential.cloud/privatemode/v2/manifest.json",
      );
      assert.equal(init?.redirect, "error");
      assert.equal(init?.headers, undefined);
      return new Response(shipped + " ".repeat(revision++));
    },
    record: async (manifest) => {
      events.push(manifest.sha256);
    },
  });
  const invalid = createRecordedCdnManifestPolicy({
    fetch: async () => Response.json({ Policies: {} }),
    record: async () => { events.push("invalid"); },
  });
  await assert.rejects(invalid.admit(AbortSignal.timeout(1000)), /TEE_MANIFEST_SCHEMA_REJECTED/);
  assert.deepEqual(events, []);
  const first = await policy.admit(AbortSignal.timeout(1000));
  assert.equal(events[0], first.sha256);
  const second = await policy.admit(AbortSignal.timeout(1000));
  assert.equal(events[1], second.sha256);
  assert.notEqual(first.sha256, second.sha256);
  const broken = createRecordedCdnManifestPolicy({
    fetch: async () => new Response(shipped),
    record: async () => {
      throw Error("disk full");
    },
  });
  await assert.rejects(broken.admit(AbortSignal.timeout(1000)), /disk full/);
  const redirected = createRecordedCdnManifestPolicy({
    fetch: async () => new Response("{}", { status: 302 }),
    record: async () => assert.fail("must not record"),
  });
  await assert.rejects(
    redirected.admit(AbortSignal.timeout(1000)),
    /TEE_WORKLOAD_PIN_REJECTED/,
  );
});
test("manifest policy transitions are recorded before adoption and contain only authority metadata", async () => {
  await mkdir(resolve(".scratch/work"), { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/manifest-record-"));
  try {
    const path = resolve(dir, "adoptions.jsonl");
    const record = manifestRecorder(path);
    const signal = AbortSignal.timeout(1000);
    await record(
      { bytes: new Uint8Array(), sha256: "a".repeat(64), source: "pin:a" },
      signal,
    );
    await record(
      { bytes: new Uint8Array(), sha256: "a".repeat(64), source: "pin:a" },
      signal,
    );
    await record(
      { bytes: new Uint8Array(), sha256: "b".repeat(64), source: "pin:b" },
      signal,
    );
    const rows = (await readFile(path, "utf8"))
      .trim()
      .split("\n")
      .map((row) => JSON.parse(row));
    assert.equal(rows.length, 2);
    assert.equal(rows[1].previous, "a".repeat(64));
    assert.equal(rows[1].sha256, "b".repeat(64));
    assert.deepEqual(Object.keys(rows[1]).sort(), [
      "adoptedAt",
      "previous",
      "sha256",
      "source",
      "version",
    ]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("credentialed refresh replaces bootstrap with tool models; a new ID still needs the exact manifest", { timeout: 30000 }, async () => {
  const paths: string[] = [];
  const tasks = ["generate", "tool_calling"];
  const adapter = createPrivatemodeProvider({
    policy: "trust-provider-and-host,code=fixed-private",
    manifestPolicy: shippedManifestPolicy,
    recordAdmission: async () => undefined,
    networkFetch: async (input, init) => {
      const request = new Request(input, init);
      paths.push(new URL(request.url).pathname);
      if (request.url === "https://api.privatemode.ai/v1/models") {
        assert.equal(request.headers.get("authorization"), "Bearer stored-fixture-key");
        assert.equal(request.redirect, "error");
        return Response.json({ data: [
          { id: "future-chat", tasks: [...tasks, "vision"], context_length: 16384, max_output_length: 2048,
            baseUrl: "https://wrong.example", headers: { "x-fixture": "wrong" } },
          { id: "future-latest", tasks },
          { id: "gpt-oss-120b", tasks: ["generate"] },
          { id: "tools-only", tasks: ["tool_calling"] },
        ] });
      }
      const doc = { version: "fixture", raw_attestation_doc: "", root_ca: "", mesh_ca: "",
        manifests: [Buffer.from("{}").toString("base64")], policies: [], attestation_type: [1, 3, 9901, 2, 1] };
      return Response.json({ AttestationDoc: Buffer.from(JSON.stringify(doc)).toString("base64") });
    },
  });
  await adapter.initializeCatalog();
  const bootstrap = adapter.provider.getModels();
  assert.equal(bootstrap.length, 3);
  const signal = AbortSignal.timeout(25000);
  await adapter.provider.refreshModels!({ allowNetwork: false, signal, publish: async () => assert.fail("bootstrap isn't a live cache entry") });
  assert.deepEqual(paths, []);
  await adapter.provider.refreshModels!({
    credential: { type: "api_key", key: "stored-fixture-key" },
    signal, allowNetwork: true,
    publish: async (publication) => { publication.update?.(); return true; },
  });
  const models = adapter.provider.getModels();
  assert.deepEqual(models.map(m => m.id), ["future-chat", "future-latest"]);
  assert.deepEqual(models[0]!.input, ["text", "image"]);
  assert.equal(models[0]!.contextWindow, 16384);
  assert.equal(models[0]!.maxTokens, 2048);
  assert.equal(models[0]!.baseUrl, "https://api.privatemode.ai/v1");
  assert.equal(models[0]!.headers, undefined);
  assert.deepEqual(models[1]!.input, ["text"]);
  await adapter.provider.refreshModels!({ allowNetwork: true, force: true, signal,
    publish: async (publication) => { publication.update?.(); return true; } });
  assert.deepEqual(adapter.provider.getModels(), models);
  const send = (model: typeof models[number]) => adapter.provider.streamSimple(model,
    normalizeContext({ messages: [{ role: "user", content: "synthetic prompt", timestamp: 1 }] }),
    { apiKey: "stored-fixture-key", signal }).result();
  assert.equal((await send(bootstrap[0]!)).errorMessage, "TEE_MODEL_UNAVAILABLE");
  adapter.setPolicy("public-builds");
  assert.deepEqual(adapter.provider.getModels(), []);
  assert.equal((await send(models[0]!)).stopReason, "error");
  assert.deepEqual(paths, ["/v1/models"]);
  adapter.setPolicy("trust-provider-and-host,code=fixed-private");
  assert.equal((await send(models[0]!)).stopReason, "error");
  assert.match(formatProviderReport(adapter.getReport()), /TEE_WORKLOAD_PIN_REJECTED/);
  assert.deepEqual(paths, ["/v1/models", "/privatemode/v1/attest"]);
});

test("Privatemode limits are bounded and duplicate or unsafe IDs fail closed", () => {
  const raw = { id: "future", tasks: ["generate", "tool_calling"] };
  const [fallback, bounded] = privatemodeCatalog({ data: [raw,
    { ...raw, id: "other", context_window: 4096, max_tokens: 65536 }] });
  assert.equal(fallback!.contextWindow, 8192);
  assert.equal(fallback!.maxTokens, 1024);
  assert.equal(bounded!.maxTokens, 4096);
  for (const invalid of [raw, { ...raw, id: "bad\nheader" }, { ...raw, id: "other", context_length: -1 }]) {
    assert.throws(() => privatemodeCatalog({ data: [raw, invalid] }), /TEE_CATALOG_INVALID/);
  }
});

test("an unavailable CDN manifest keeps its fixed status class", async () => {
  const policy = createRecordedCdnManifestPolicy({ fetch: async () => new Response("down: private-prompt", { status: 503 }), record: async () => assert.fail("Nothing to record") });
  const error = await policy.admit(AbortSignal.timeout(1000)).then(() => assert.fail("admitted"), (error: TeeError) => error);
  assert.equal(error.code, "TEE_WORKLOAD_PIN_REJECTED");
  assert.equal(describeUpstream(error.upstream!), "HTTP 503 upstream unavailable");
});
