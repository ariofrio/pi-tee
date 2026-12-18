# Chutes

Load `packages/chutes/dist/extension.js` from the [locked checkout](../quick-start.md), then `/login chutes`. The API-key fallback is `CHUTES_API_KEY`.

## Admission and trust

The instance-key route is A3/G3/X3, with fresh H1/H2 from [shared TDX floors](../reference/hardware-policy.md#intel-tdx). The tightest H1 policy is `trust-provider-and-host,host=current`; supported H2 instances need `host=outdated-firmware`. Only Intel TDX v4 is offered; SNP, stale/unbound/malformed/debug/service-TD evidence fails. [Evidence appraisal](../../packages/chutes/src/evidence.ts).

Each request challenges each candidate instance with its own fresh nonce on Chutes' single-instance evidence route; the quote binds the selected ML-KEM-768 key and the SPKI that authenticates its signed envelope. Instances on Chutes' VM image 1.6.0 or later bind the nonce and key inside a hash that also covers the container image digest, the chute, the launch config and the exact GPU and NVSwitch evidence strings ([sek8s layout](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/docs/tee-verification.md#L125)). Such an entry must name the requested chute and the launch config discovery lists for the instance, and its signed body must carry those same values under the 1.6.0 field names. An entry with no workload must use the earlier fields only. Mixed or ambiguous bodies are rejected, including a signed body that repeats any member name. The image digest is reported, not compared with a published value, so A3 remains. The chute-wide evidence route is not used: Chutes serves it to each account or client IP at most once a minute per chute. The API TLS key is not inferred to be attested. Every candidate must qualify before encryption; rejected instances cannot promote another candidate or authorize content.

Software and key custody are unverified to a fixed/public release, so A3 remains. Provider-assembled GPU lists cannot establish complete serving coverage under A3, so G3 remains; no GPU reports go to NRAS. Egress/storage are unverified, so X3 remains. Chutes-controlled code can forward plaintext or release keys to unseen recipients; authentication of the first encrypted recipient cannot close its internal serving implementation. Provider commitments do not raise levels.

## Content and metadata

The complete guarded Chat Completions JSON body is gzip-compressed and encrypted to the freshly authenticated instance key, using ML-KEM-768, HKDF-SHA256 and ChaCha20-Poly1305. This includes messages, tool definitions and results, reasoning controls and the client's ephemeral response public key. The public API relays ciphertext. Response content is decrypted only after AEAD authentication. A new response key is generated for every request, and replayed frames are rejected. Each sealed frame may hold only blank lines and `data: ` lines carrying a JSON object or `[DONE]`. The stream ends at the instance's sealed `data: [DONE]`, which is passed to Pi only after the stream has closed cleanly:

- **Close without the sealed `[DONE]`.** Rejected as truncation.
- **Relay's plaintext `data: [DONE]`.** Optional, and accepted only after the sealed one.
- **Data after the sealed `[DONE]`.** Rejected, whatever network read it arrives in; only sealed blank lines may follow.

Each frame is authenticated on its own, not as part of a sequence. The relay can therefore drop or reorder whole sealed frames without detection, as long as the sealed `[DONE]` still arrives. Only a missing terminal marker is detected as an incomplete stream. [Transport](../../packages/chutes/src/transport.ts), [encryption](../../packages/chutes/src/crypto.ts), [official protocol](https://github.com/chutesai/e2ee-proxy/tree/e213a090cb82be3b4556ce0f2fbd912406001477).

Chutes' licensed E2EE clients are written in Python and Lua, and its browser test client (Rust compiled to WebAssembly) carries no license, so pi-tee implements the protocol with Noble primitives. [`npm run check:chutes-peer`](../../scripts/check-chutes-peer.ts) holds it to that browser client, [chutesai/e2ee-test](https://github.com/chutesai/e2ee-test/tree/0e3543180543c0c22637efb47a243d169ff0ab24), fetched by commit and SHA-256: both clients' requests open to the same payload, and each decrypts streams sealed to the other's response key.

The ordinary, hostname-verified WebPKI endpoints see these fields:

| Endpoint | Credential and metadata |
| --- | --- |
| `llm.chutes.ai/v1/models` | Public catalog GET, ordinary HTTP transport headers, client IP and timing; no API key or request content. |
| `api.chutes.ai/e2e/instances/<chute ID>` | `Authorization: Bearer <API key>`, chute ID, `Accept`, `Cache-Control`, transport headers, client IP and timing. Returns instance keys and single-use invocation tokens. |
| `api.chutes.ai/instances/<instance ID>/evidence?nonce=<challenge>` | `Authorization: Bearer <API key>`, the candidate instance ID and a fresh client nonce, `Accept`, `Cache-Control`, transport headers, client IP and timing; no request content. One request per candidate tried, counted against the account's evidence rate limit. |
| `api.chutes.ai/e2e/invoke` | API key in `Authorization`; `X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce` (invocation token), `X-E2E-Stream`, `X-E2E-Path`, `Content-Type`; transport headers, encrypted sizes, client IP and timing. No plaintext prompt, tool or reasoning fields. |

Invocation additionally sends `Host`, `Content-Length` and `Connection: close`; discovery and catalog requests use runtime-generated transport headers, including encoding and user-agent where applicable. Caller headers and session-affinity fields are not forwarded. The public API's TLS key is **not attested**. Invocation owns a hostname-verified WebPKI TLS 1.3 socket and sends exactly one HTTP request, including after HTTP 421; discovery and catalog use the runtime's normal WebPKI verification and minimum version without downgrade. The API can associate a chute ID with its model and account. Provider billing counters outside response encryption are not enclave-authenticated; only numeric token counters are passed through. The relay remains trusted for the order and completeness of sealed response frames, for billing and for availability. Chutes and its selected runtime receive decrypted content; its subsequent handling is unverified. Intel PCS sees collateral lookups and their timing.

Invocation-token and attestation expiry are checked before dispatch. Chutes allows each account 30 evidence requests a minute across both evidence routes. When the single-instance route answers 429, the request waits once for its `Retry-After` (delta-seconds or an HTTP-date; any other value ends the request), then challenges the same instance with a new nonce, but only if at least 15 seconds of the invocation tokens' life would remain; otherwise, or on a second 429, it fails as rate-limited without trying other instances, which share the same budget. The transport sends once, rejects redirects and refuses resend or replacement-key recovery. Failures never use a plaintext API or weaker route. Cancellation aborts local work and network reads; it does not prove remote generation has stopped.

## Discovery and diagnosis

Discovery admits declared confidential tool-chat models with an instance-discovery ID. There is no plaintext route or silent fallback. `/chutes status` reports current levels, trusts, gaps and transport disclosures. A listed model whose instances serve no evidence, such as `Qwen/Qwen3-235B-A22B-Thinking-2507-TEE` on 2026-10-09, stays listed and fails with `HTTP 400 evidence unavailable`; a 429 shows as `rate-limited`. [Diagnosis](../quick-start.md#diagnose-a-blocked-request). Use [shared commands](../reference/commands-settings.md) and [limits](../reference/support-limits.md).

[Credentialed validation and receipt matrix](../chutes-validation.md) distinguish accepted from rejected samples; they do not establish permanent model ratings. Real private evidence replay is separate from synthetic cryptographic tests. [Qualification procedure](../procedures/live-validation.md).
