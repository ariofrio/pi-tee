import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readBoundedBody } from "../packages/core/src/transport.js";

export const COMMIT = "0e3543180543c0c22637efb47a243d169ff0ab24";

export async function fetchPeerFile(name: string, digest: string, signal: AbortSignal, fetch = globalThis.fetch) {
  const get = (owner: string) => fetch(`https://raw.githubusercontent.com/${owner}/e2ee-test/${COMMIT}/src/wasm/${name}`,
    { signal, redirect: "error", credentials: "omit" });
  let response = await get("chutesai");
  if (response.status === 404 || response.status === 410) {
    await response.body?.cancel();
    response = await get("0xkydo");
  }
  if (response.status !== 200) {
    await response.body?.cancel();
    assert.fail(`${name}: HTTP ${response.status}`);
  }
  const bytes = await readBoundedBody(response.body, 512 * 1024, signal);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), digest, `${name} does not match its pin`);
  return bytes;
}
