# Privatemode

Load `packages/privatemode/dist/extension.js` from the [locked checkout](../quick-start.md), then `/login privatemode`. The API-key fallback is `PRIVATEMODE_API_KEY`. The proxyless API is excluded.

## Admission and trust

The route is A2/H3/G3/X3, admitted most tightly by `trust-provider-and-host,code=fixed-private`. Exact manifest/policy pins cover every deployment-key recipient, including other workloads sharing the secret. Fresh Coordinator authentication does not establish fresh serving-worker CPUs or complete GPU coverage. Operator-readable container logs and raw OTLP forwarding to an unattested collector prevent a metadata-only handling claim. A reproduced subset of images cannot establish an A1 serving closure.

Every request uses an isolated hash-checked SDK 1.58.0 verifier, fresh nonce and authenticated mesh CA/secret exchange. Unknown/case-aliased fields, byte-different manifests and extra/omitted/duplicated policies fail before key exchange. Only then is the complete chat JSON encrypted and each response frame authenticated. No cached quote/secret extends admission. There is one inference send, without mismatch re-fetch, rotation recovery or fallback. [Implementation/source investigation and dated negatives](../evidence/providers/privatemode-validation.md).

## Manifest admission

**Default: `PI_PRIVATEMODE_MANIFEST_MODE=release-attested`.** Before bootstrap, pi-tee hashes the exact [CDN manifest](https://cdn.confidential.cloud/privatemode/v2/manifest.json). The [offline verifier](../../tools/github-release-verifier/README.md) requires GitHub's Attester certificate (URI SAN `https://dotcom.releases.github.com`) and RFC 3161 timestamp under pinned GitHub roots. The signed in-toto release v0.2 statement must bind the [Privatemode publisher and repository](https://github.com/edgelesssys/privatemode-public), stable version tag, release subject SHA-1 and `manifest.json` SHA-256. On discovery, the matching release must also be anonymously visible, published and [immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases). The Coordinator must present exactly those bytes and the corresponding policy set. New code pins must therefore be released publicly before use, not merely served by a CDN.

This trusts Privatemode's release authority and GitHub's release attester, timestamping and publication controls. The release is **not** build provenance, public source for every workload, an independent review or a public transparency log (no Rekor). A malicious release or rollback to an earlier valid release can pass. Deletion does not invalidate cached proof of prior publication. Root rotation requires a reviewed verifier update. Neither the release nor its timestamp proves serving-worker freshness.

- **`TEE_MANIFEST_RELEASE_UNAVAILABLE`**: no attestation yet, GitHub unavailable or discovery throttled. The CDN can lead publication by 15–20 minutes. Retry later; no automatic retry or fallback.
- **`TEE_MANIFEST_RELEASE_REJECTED`**: no valid matching bundle or public immutable release, or unsafe/corrupt cache. **`TEE_MANIFEST_SCHEMA_REJECTED`**: the manifest is outside the [supported SDK 1.58.0 profile](../../packages/privatemode/src/manifest-schema.ts). All modes reject unknown, duplicated or case-aliased fields before bootstrap.
- Discovery uses at most two anonymous GitHub requests (one bounded page by digest, up to eight inline bundles, then the release by tag). A two-minute cold-lookup cooldown limits use of the shared 60/hour allowance. On POSIX with built-in SQLite, `$XDG_CACHE_HOME/pi-tee/privatemode-releases` (default under `~/.cache`) stores owner-only evidence by digest, not an authorization flag. Systems without POSIX ownership checks or built-in SQLite keep the last proof in memory only. Every hit repeats local signature, identity and digest checks. **Prior anonymous visibility relies on trusted local cache state.** GitHub's signed statement binds the release and asset, not who could view them. On a hit the client trusts the cached record of the anonymous lookup; it does not check visibility again.
- For a shared disk cache, an exclusive SQLite transaction serializes cooldown renewal and GitHub quota resets. A competing cache miss returns `TEE_MANIFEST_RELEASE_UNAVAILABLE`. Process exit releases the lock automatically; the cooldown and any recorded quota reset still apply.

**Opt-in: `PI_PRIVATEMODE_MANIFEST_MODE=hard-pin`.** The shipped manifest is [v1.68.0](../../packages/privatemode/manifests/v1.68.0.json), SHA-256 `3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587`, as served by Privatemode's CDN. [What changed from v1.58.0](../evidence/providers/2026-12-18-privatemode-v1.68.0-pin.md). Every different manifest is rejected before key exchange with `TEE_WORKLOAD_PIN_REJECTED`, even if the provider publishes it. Setting `PI_PRIVATEMODE_MANIFEST_PATH` alone also selects hard-pin with a local manifest; its bytes are captured once per provider instance and held immutable. Restart to adopt a changed file.

Explicit `PI_PRIVATEMODE_MANIFEST_MODE=logged-cdn` instead authorizes pi-tee to fetch [the CDN manifest](https://cdn.confidential.cloud/privatemode/v2/manifest.json) for each request and adopt its exact bytes only after schema validation and a successful change record. It cannot be combined with a local path. This trusts Privatemode's CDN to choose each new private-code pin; it does not establish a public release, reproduction or review approval. Fetch or recording failure blocks the request. The SDK's high-level client and its automatic mismatch re-fetch are never used in any mode.

Adoptions append digest, previous digest, source and timestamp to `$XDG_STATE_HOME/pi-tee/privatemode/manifest-admissions.jsonl` (default `~/.local/state`). No credential, prompt or quote is recorded. New directories/files use modes 700/600.

## Plaintext and metadata

| Party | Data available |
| --- | --- |
| Local OS/runtime, Pi, extensions and tools | Credentials and conversation plaintext; these remain trusted. |
| Ordinary WebPKI gateway `api.privatemode.ai` | Bearer API key, URL/path, model header, client/version, secret ID, request ID, salted content-derived shard keys, estimated content tokens when supplied, OAE exchange header, runtime-added User-Agent/accept-* headers, ciphertext size, timing and source IP. The chat JSON body and response body stay encrypted. Catalog requests expose the API key and requested path. |
| Bootstrap gateway | Fresh nonce, attestation evidence, manifest/policy hashes, mesh certificates, client ephemeral public key, encapsulated key and exchange signature, in addition to credential and traffic metadata. No chat content is supplied to bootstrap. |
| Intel/AMD collateral endpoints | Certificate/platform identifiers and request timing, without API credentials or conversation content. |
| Manifest-admitted key holders | Decrypted conversation, tools, reasoning and response bytes: secret service, inference proxies/engines, GPU devices and other admitted workloads able to obtain the shared deployment secret. Privatemode, its serving hosts and the admitted code's custody/recovery behavior remain trusted. |
| Operators and telemetry collectors | Container logs are readable and the OTLP relay can forward arbitrary raw payloads. Deployed retention, training, logging and egress behavior are unverified; X3 makes no content-free export guarantee. |
| CDN (release-attested or logged-CDN) | Manifest GET, timing and source IP; no API credential or conversation content. |
| GitHub (release-attested cache miss) | Repository, manifest digest, release tag, timing and source IP; no API credential or conversation content. |

The gateway uses hostname-verified WebPKI HTTPS with the platform's TLS 1.2+ default, redirect rejection and fixed paths. Prompt encryption authenticates an attested key before any content crosses that hop. This follows the owner's explicit credential/metadata exception; the ordinary gateway is not an attested plaintext endpoint. No NRAS calls occur, including with `verifier=nras`.

## Models and reasoning

After login, use `/privatemode models refresh` to replace the startup snapshot with the authenticated [catalog](https://api.privatemode.ai/v1/models). Pi can also restore a cached catalog. The shipped three-model snapshot does not count as a fresh lookup. Only entries with both `generate` and `tool_calling` qualify; `vision` enables images. Aliases appear separately. Selecting one sends just that ID, never a second request to another name. Prefer a versioned ID for template-specific controls.

[Catalog limits](../../packages/privatemode/src/catalog.ts) take precedence. Without a context limit, the fallback is 1,048,576 tokens for DeepSeek V4.1 Flash and GLM 5.3 templates, 131,072 for GPT-OSS and 8,192 otherwise. Output is capped at context and defaults to one eighth of it, up to 32,768 tokens. Prices are unavailable. These are planning values, not verified limits.

[Known templates](../../packages/core/src/catalog.ts) use top-level `reasoning_effort`, restricted by advertised support. Both Pi streaming APIs round an unsupported effort up to the next supported level or use the strongest available one, even after payload hooks. For DeepSeek V4.1 Flash (including dated checkpoints) and GLM 5.3, minimal/low sends `low`, medium/high sends `high` and max sends `max`. Off sends `none` on DeepSeek and when advertised on GLM; otherwise it selects the weakest supported effort. GPT-OSS uses low/medium/high, with off and minimal selecting low. Unknown templates, including unversioned rolling aliases such as `deepseek-flash-latest`, use the server default: no effort is sent, which does **not** guarantee reasoning is disabled.

Model names do not choose a key recipient. Each request must still authenticate the same full manifest and policy set before secret exchange. The [v1.68.0 deployment and live checks](../evidence/providers/2026-12-18-privatemode-catalog.md) place the three DeepSeek Flash names under one already admitted workload. Neither the catalog nor the shared key proves which worker or weights answered.

Use the [shared commands](../reference/commands-settings.md) and [payload/lifetime limits](../reference/support-limits.md). Cancellation terminates workers and readers; it does not prove remote generation stopped. Retention/training/audit commitments have not been appraised and do not gate admission. [Live procedure](../procedures/live-validation.md).
