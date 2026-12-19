import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { fetchPeerFile } from "../scripts/chutes-peer-download.js";

const name = "chutes_e2ee_wasm.js";
const path = `e2ee-test/0e3543180543c0c22637efb47a243d169ff0ab24/src/wasm/${name}`;
const bytes = new TextEncoder().encode("synthetic peer");
const pin = createHash("sha256").update(bytes).digest("hex");

function delivery(...responses: Response[]) {
  const calls: string[] = [];
  const signal = AbortSignal.timeout(5000);
  const run = () => fetchPeerFile(name, pin, signal, async (url, init) => {
    calls.push(String(url));
    assert.equal(init?.redirect, "error");
    assert.equal(init?.signal, signal);
    assert.equal(init?.headers, undefined);
    return responses.shift()!;
  });
  return { run, calls };
}

const source = `https://raw.githubusercontent.com/chutesai/${path}`;
const copy = `https://raw.githubusercontent.com/0xkydo/${path}`;

test("Chutes peer delivery uses the identical commit and pin when the original file is gone", async () => {
  const primary = delivery(new Response(bytes));
  assert.deepEqual(await primary.run(), bytes);
  assert.deepEqual(primary.calls, [source]);
  for (const status of [404, 410]) {
    const fallback = delivery(new Response(null, { status }), new Response(bytes));
    assert.deepEqual(await fallback.run(), bytes);
    assert.deepEqual(fallback.calls, [source, copy]);
  }
});

test("Chutes peer delivery never falls back on bad bytes or other HTTP errors and rejects an altered copy", async () => {
  for (const status of [302, 403, 429, 500]) {
    const d = delivery(new Response(null, { status }), new Response(bytes));
    await assert.rejects(d.run(), new RegExp(`HTTP ${status}`));
    assert.deepEqual(d.calls, [source]);
  }
  const bad = delivery(new Response("changed"), new Response(bytes));
  await assert.rejects(bad.run(), /does not match its pin/);
  assert.deepEqual(bad.calls, [source]);
  const altered = delivery(new Response(null, { status: 404 }), new Response("changed"));
  await assert.rejects(altered.run(), /does not match its pin/);
  assert.deepEqual(altered.calls, [source, copy]);
  const large = delivery(new Response(new Uint8Array(512 * 1024 + 1)));
  await assert.rejects(large.run(), { code: "TEE_BODY_TOO_LARGE" });
  assert.deepEqual(large.calls, [source]);
});
