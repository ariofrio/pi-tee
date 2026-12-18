import { checkManifestSchema } from "./manifest-schema.js";
import { verifyManifestRelease } from "./release.js";
import { createHash } from "node:crypto";
import { readFile, mkdir, appendFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { TeeError, fetchUpstream, readBoundedBody } from "pi-tee-core";

export interface AdmittedManifest {
  bytes: Uint8Array;
  sha256: string;
  source: string;
}
/** Local software admission alone cannot raise a route above A2. */
export interface ManifestAdmissionPolicy {
  admit(signal: AbortSignal): Promise<AdmittedManifest>;
}
export const MANIFEST_SHA256 =
  "3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587";
export function createPinnedManifestPolicy(
  bytes: Uint8Array,
  sha256: string,
  source: string,
): ManifestAdmissionPolicy {
  const pin = Uint8Array.from(bytes);
  if (createHash("sha256").update(pin).digest("hex") !== sha256)
    throw new TeeError("TEE_WORKLOAD_PIN_REJECTED");
  return {
    async admit(signal) {
      signal.throwIfAborted();
      return { bytes: Uint8Array.from(pin), sha256, source };
    },
  };
}
export const shippedManifestPolicy: ManifestAdmissionPolicy = {
  async admit(signal) {
    const bytes = await readFile(
      new URL("../manifests/v1.68.0.json", import.meta.url),
    );
    return createPinnedManifestPolicy(
      bytes,
      MANIFEST_SHA256,
      "pi-tee:privatemode/v1.68.0",
    ).admit(signal);
  },
};
export const MANIFEST_CDN_URL =
  "https://cdn.confidential.cloud/privatemode/v2/manifest.json";
async function cdnBytes(signal: AbortSignal, networkFetch?: typeof globalThis.fetch) {
  const response = await fetchUpstream(
    networkFetch ?? globalThis.fetch,
    MANIFEST_CDN_URL,
    { signal, redirect: "error", credentials: "omit" },
    "evidence",
    "TEE_WORKLOAD_PIN_REJECTED",
  );
  if (
    response.redirected ||
    (response.url && response.url !== MANIFEST_CDN_URL)
  )
    throw new TeeError("TEE_WORKLOAD_PIN_REJECTED");
  return readBoundedBody(response.body, 1024 * 1024, signal);
}

export function createReleaseAttestedManifestPolicy(networkFetch?: typeof globalThis.fetch): ManifestAdmissionPolicy {
  return {
    async admit(signal) {
      const bytes = await cdnBytes(signal, networkFetch);
      checkManifestSchema(bytes);
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      const source = await verifyManifestRelease(sha256, signal, networkFetch);
      signal.throwIfAborted();
      return { bytes, sha256, source };
    },
  };
}

export function createRecordedCdnManifestPolicy(options: {
  fetch?: typeof globalThis.fetch;
  record: (manifest: AdmittedManifest, signal: AbortSignal) => Promise<void>;
}): ManifestAdmissionPolicy {
  return {
    async admit(signal) {
      const bytes = await cdnBytes(signal, options.fetch);
      const parsed = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
      if (
        !parsed ||
        typeof parsed.Policies !== "object" ||
        !parsed.Policies ||
        Array.isArray(parsed.Policies)
      )
        throw new TeeError("TEE_WORKLOAD_PIN_REJECTED");
      const manifest = {
        bytes,
        sha256: createHash("sha256").update(bytes).digest("hex"),
        source: MANIFEST_CDN_URL,
      };
      await options.record(manifest, signal);
      signal.throwIfAborted();
      return manifest;
    },
  };
}
export function manifestPolicyFromEnvironment(
  record: (manifest: AdmittedManifest, signal: AbortSignal) => Promise<void>,
  networkFetch?: typeof globalThis.fetch,
  env: NodeJS.ProcessEnv = process.env,
): ManifestAdmissionPolicy {
  const path = env.PI_PRIVATEMODE_MANIFEST_PATH;
  const mode = env.PI_PRIVATEMODE_MANIFEST_MODE ?? (path ? "hard-pin" : "release-attested");
  if (mode === "release-attested" && !path)
    return createReleaseAttestedManifestPolicy(networkFetch);
  if (mode === "logged-cdn" && !path)
    return createRecordedCdnManifestPolicy({ record, fetch: networkFetch });
  if (mode !== "hard-pin") throw new TeeError("TEE_WORKLOAD_PIN_REJECTED");
  if (!path) return shippedManifestPolicy;
  let pin: Promise<ManifestAdmissionPolicy> | undefined;
  return {
    async admit(signal) {
      pin ??= readFile(path).then((bytes) =>
        createPinnedManifestPolicy(
          bytes,
          createHash("sha256").update(bytes).digest("hex"),
          `file:${path}`,
        ),
      );
      return (await pin).admit(signal);
    },
  };
}
export function manifestRecorder(
  path = join(
    process.env.XDG_STATE_HOME ?? join(homedir(), ".local/state"),
    "pi-tee/privatemode/manifest-admissions.jsonl",
  ),
) {
  let previous: string | undefined;
  let previousSource: string | undefined;
  let loaded = false;
  let queue = Promise.resolve();
  return (manifest: AdmittedManifest, signal: AbortSignal) => {
    queue = queue
      .catch(() => undefined)
      .then(async () => {
        signal.throwIfAborted();
        if (!loaded) {
          try {
            const rows = (await readFile(path, "utf8"))
              .trim()
              .split("\n")
              .filter(Boolean);
            if (rows.length) {
              const last = JSON.parse(rows.at(-1)!);
              if (
                typeof last.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(last.sha256)
              )
                throw Error("invalid admission journal");
              previous = last.sha256;
              previousSource = last.source;
            }
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
          }
          loaded = true;
        }
        if (previous === manifest.sha256 && previousSource === manifest.source) return;
        await mkdir(dirname(path), { recursive: true, mode: 0o700 });
        await appendFile(
          path,
          JSON.stringify({
            version: 1,
            previous: previous ?? null,
            sha256: manifest.sha256,
            source: manifest.source,
            adoptedAt: new Date().toISOString(),
          }) + "\n",
          { mode: 0o600 },
        );
        previous = manifest.sha256;
        previousSource = manifest.source;
      });
    return queue;
  };
}
