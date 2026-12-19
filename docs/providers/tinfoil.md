# Tinfoil

Load `packages/tinfoil/dist/extension.js` from the [locked checkout](../quick-start.md), then `/login tinfoil`. The API-key environment fallback is `TINFOIL_API_KEY`.

## Public workers

Classic public admission covers `gemma4-31b`, `deepseek-v4-1-flash` and `glm-5-3` when the live catalog and workers qualify. Current protected workers can meet the default `public-builds,egress=metadata`. [Admission table](../providers.md), [exact publisher/manufacturer and key-custody contract](../contracts/tinfoil-public-builds.md).

[V3 discovery](../contracts/tinfoil-public-builds.md#v3-worker-candidates) also covers DeepSeek 1214, GPT-OSS, tool-capable Safeguard, Inkling, Kimi and Llama. **V3 cannot dispatch yet**, even if the CPU and public releases verify. Live qualification and independent review remain necessary. Earlier results do not qualify these workers.

The [verifier profiles](../../tools/tinfoil-v3/README.md#model-eligibility) supply v3 catalog eligibility. While gated, dispatch skips v3-only worker routes outright and stops mixed-generation discovery before probing a v3 project. Prompt-free ratings can still appraise those projects but get no keys. In auto mode each worker route gets a share of the remaining time, reserving shares for later eligible routes and the send. Each route keeps up to eight timely qualified workers through the final comparison, even if its share runs out. If a stronger worker expires during another appraisal, the best still-valid alternative competes at its own levels. Only the winner opens a worker transport or claims a reuse lease; neither its lifetime nor the deadline restarts. Late results cannot enter the ranking. The caller’s deadline or cancellation ends the whole request; the selection timer does not own the selected stream. The router remains unavailable unless its own levels satisfy the request policy; a dispatch failure never starts another send.

Every dispatch freshly appraises CPU evidence, public guest/workload/container/runtime inputs, quote-bound serving keys, declared serving-GPU coverage and applicable hardware checks. Authenticated compatible releases from the named workflows update automatically without maintained deployment pins; B3/S3 is neither independent reproduction nor per-release review.

SEV-SNP evidence (Genoa or Turin) below local floors can be H2 while preserving publisher minima, revocation, nonce/key binding and production restrictions. Intel `OutOfDate` public workers are rejected under every policy by the pinned verifier. G2 authenticated gaps need explicitly admitting thresholds; `gpu=unchecked` skips GPU appraisal and rates G3. Local is the default; NRAS uses the same GPU rules with added service trust. [Hardware rules](../reference/hardware-policy.md).

Direct checks the appraised SPKI on the actual TLS 1.3 socket before credentials/ciphertext. That quote-bound key replaces WebPKI endpoint authorization. The encrypted transport sends once, rejects reconnect/resend and rechecks admission after hooks and at TLS handoff.

## Isolation

`/tinfoil status` reports public workers' [isolation](../security-model.md#isolation) level and each criterion C1–C9. It never affects admission or selection.

For classic workers, the guest's `tinfoilsh/cvmimage` source commit comes from its authenticated build provenance. pi-tee fetches that commit and its file tree from GitHub's API and checks both against the commit hash; an unsigned commit cannot be rebuilt exactly from the API, so its criteria stay unknown. pi-tee then compares the files that define each criterion with the [reviewed revisions](../evidence/tinfoil/2026-11-22-guest-confinement.md). A criterion keeps its reviewed status only while all its files equal one reviewed revision. Otherwise it is unknown, and a change to a criterion that was met is reported as a possible regression. The lookup never delays a request. A request uses only a source this process has already verified, or one verified while its worker was appraised; otherwise it reports every criterion unknown while one background lookup per guest commit completes for later requests. Its parsing and hashing run in a worker thread, on at most 1 MiB and 4,096 tree entries. A failed lookup leaves the criteria unknown and is retried at most once a minute. Verified lookups are kept in memory and cached like the build chain's [GitHub metadata](../reference/commands-settings.md).

A matching guest is I3. Engine network confinement (C2) and no unmeasured widening (C8) are met. Exposure (C1), the metadata channel (C5) and non-IP channels (C7) are partial. Destinations (C3), front/gateway separation (C4), key custody (C6) and the runtime control path (C9) fail as reviewed: the shim both decrypts bodies and can reach any address, so the client cannot establish its confinement independently of its code. The router remains I3 without criteria.

## Billing gateway

Classic DeepSeek and GLM can use `inference-gateway.tinfoil.sh`; classic Gemma is excluded. An equally strong direct session takes priority. A weaker qualifying direct worker does not suppress a potentially stronger gateway worker. Untrusted catalog/relay delivery supplies routing hints and nonce-bound evidence, never software or key authority. The same full worker appraisal establishes levels. Direct is preferred because fewer parties receive credentials/metadata.

The unattested WebPKI TLS 1.3 gateway receives the API key, model, headers and worker host. Inference names the worker through `X-Tinfoil-Model`, `X-Tinfoil-Seal` and `X-Tinfoil-Enclave-Url`; EHBP seals the complete body to its own appraised HPKE key. The seal is routing, not cryptographic host authorization. Another worker cannot decrypt it or authenticate a substituted response. The gateway is not a new plaintext recipient.

A 412 means the sealed worker is unavailable and is terminal: no reroute, re-appraisal or resend. A later request starts with fresh evidence/sealing under the same policy. Non-200 responses, redirects, rotation errors and dropped connections also fail. `/tinfoil status` discloses credential recipients, preference/failure reasons and the strongest rejected gateway worker's levels/failing axes.

EHBP authenticates individual frames but has no authenticated end marker. The gateway can truncate at a frame boundary: Pi detects a missing completion `finish_reason`, while trailing usage can vanish silently. EHBP also has no anti-replay: the relay can replay a sealed request to the same worker, causing duplicate inference/billing and an authentic duplicate response. Client send-once cannot prevent relay replay. Billing truthfulness and availability are outside the contract. [Pinned protocol investigation and Node/Bun validation](../evidence/tinfoil/gateway-validation.md).

## Router

The router requires `trust-provider-and-host` and remains A3/H3/G3/X3, counting hidden workers and sidecars. Even `host=outdated-firmware` excludes this route. Before each dispatch pi-tee uses the same WASM verifier as classic direct workers, without Tinfoil's SDK. It checks fresh nonce-bound evidence from `inference.tinfoil.sh`, manufacturer collateral and revocation, the signed platform policy and local firmware floors. It authenticates the router's tagged release from [tinfoilsh/confidential-model-router](https://github.com/tinfoilsh/confidential-model-router) through its public workflow on GitHub-hosted runners. That identity never authorizes a model worker.

For the SEV-SNP router only, pi-tee accepts a `-dev` machine policy if it is at least as strict as the same family's `-prod` policy in the same authenticated platform release. The [helper](../../tools/tinfoil-public-build/release.go) selects the canonical pair from the authenticated CPUID (`amd-genoa` or `amd-turin`). It rejects development aliases and missing production counterparts. Before applying local floors, it compares firmware and guest minima, each reported and launch TCB component and both sets of required mitigation bits. The [v2/classic comparison](../../tools/tinfoil-public-build/platform.go) preserves every bit of the 64-bit masks. The host may disable SMT but not enable it against production policy. Other fields must match exactly. The quote must satisfy the selected policy itself. Direct and gateway workers and all TDX machines still require `-prod`.

The route already requires trusting both Tinfoil and the host. Policy comparison cannot establish how Tinfoil operates a development machine. `/tinfoil status` shows the machine label and the router component's own H level (H2 below local floors), separately from the route's H3. If appraisal fails, it reports the helper's specific rejection code when available.

The request is sealed to the attested HPKE key and sent once over TLS pinned to the attested key. A key rotation, a backend behind the same name that holds different keys, or any other failure ends the dispatch without re-appraisal or resend; a backend sharing the attested keys cannot be told apart from the appraised router. The router decrypts every request and selects workers whose code, CPU and GPU evidence never reach the client. It cannot establish downstream software, key custody, GPU protection or handling, and web-search paths can expose plaintext. [Router appraisal record](../evidence/tinfoil/router-appraisal.md).

## Limits and diagnosis

A fresh random encrypted `cache_salt` is generated per public dispatch. This defeats cross-turn prompt caching and can increase prefill work and cost. Per-request caching is a privacy choice, not a billing guarantee.

Public workers are rediscovered/appraised per request unless `appraisal=reuse` [reuses an accepted appraisal](../reference/policy.md#appraisal-reuse) for up to a minute. Delivery can withhold candidates or close ingress; no availability promise is made. Authenticated immutable caching does not extend fresh CPU/GPU/key/witness checks. [Limits](../reference/support-limits.md), [storage](../reference/commands-settings.md), [required serving contract](../contracts/tinfoil-public-builds.md).

Tinfoil commitments have not been reviewed and do not gate admission. Historical router-only model/configuration findings and independent implementation reviews remain in the [design snapshot](../evidence/client/2026-10-09-design-assessment.md#provider-assessment) and [review archive](../archive/reviews/README.md). Use the live catalog rather than historical model availability statements.
