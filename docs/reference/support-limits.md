# Support and limits

Use the locked workspace with Pi 1.0.4 and Node 24 except for Tinfoil v3. Local NVIDIA and Tinfoil CPU/release verification ships as hash-checked WASM; users need no compiler, container or native helper. Qualification is narrower than an architecture target.

**Tinfoil v3:** Dispatch, diagnostic sessions and ratings are limited to [four gateway pairs](../evidence/tinfoil/2026-12-19-v3-gateway.md) on **Node 26.15.0, Linux x64, locked Pi 1.0.4**. Put that Node and npm first on `PATH` for install, build and execution. Keep runtime security defaults and disable core dumps (`ulimit -c 0`).

Use the checkout's `node_modules/.bin/pi`, not a global Pi. The [runtime check](../../packages/tinfoil/src/worker-profile.ts) resolves the two installed Pi peers and requires the actual Node main entry for every v3 inference request to resolve to that same agent package's `dist/cli.js` or `dist/bundle/cli.js`. Normal launcher symlinks work. A separate installation (even the same version), an unknown extension host or a wrapper with a different main entry does not qualify. The [live harness](../procedures/live-validation.md#tinfoil-worker-qualification) requires the checkout’s unbundled entry for automatic production Tinfoil runs and v3 pins. Both provider stream methods enforce this requirement under automatic selection, pinned selection and custom registration. Importing Pi from a wrapper does not qualify, even if it imports the locked CLI.

Outside that CLI, the library supports only prompt-free v3 diagnostics and [ratings](ratings.md) on the stated runtime with the same locked peers. An appraisal cannot be converted into a dispatch: diagnostic sessions have no usable v3 transport.

This guards against installation mix-ups, not malicious local execution. It trusts Node, its entry arguments, the filesystem and locked package contents, loaders, hooks and local extensions. It does not authenticate local code or qualify freshly resolved dependencies.

A closed-gate appraisal on Node 24.22.1 hit a native WASM `CHECK` in `UnregisterWasmAllocation` (`jit_page_->allocations_.erase(addr) == 1`). The signature matches [nodejs/node#66366](https://github.com/nodejs/node/issues/66366). The [v3 qualification target](../procedures/live-validation.md#tinfoil-worker-qualification) is Node 26.15.0, whose V8 includes the [wrapper lifetime fix](https://github.com/v8/v8/commit/9b8ca54d5a6b6c615eb7ad6d9e2bdca7f8cb1a81). This observation does not establish the cause of every crash or guarantee stability on Node 26.

| Scope | Support / qualification |
| --- | --- |
| Desktop WASM hosts and owned TLS transport | [Verifier CI](../../.github/workflows/wasm-verifiers.yml) covers Linux/macOS/Windows, x64/ARM64, Node and Bun; these checks do not send inference |
| Classic Tinfoil public direct and billing gateway | Node and Bun live Pi suites are recorded for the stated models/revisions in [evidence](../evidence/README.md#tinfoil) |
| NEAR Direct (deprecated), Chutes, Privatemode | Node/Bun adapter checks and sampled live suites are in [provider evidence](../evidence/README.md#other-providers) |
| NEAR Gateway | [Node live Pi suites](../evidence/nearai/2026-12-18-direct-sunset.md) and [earlier Node/Bun inference](../evidence/nearai/gateway-socket.md); no Bun-compiled Pi suite |
| Tinfoil router | Uses the public-direct WASM verifier and owned transport; Node live appraisal and inference recorded in the [router appraisal record](../evidence/tinfoil/router-appraisal.md). No Bun-compiled Pi router suite has been run since the SDK was removed |
| Android/Termux | Client target; emulator credential-free appraisal recorded in [portability evidence](../evidence/client/portable-verification.md). No Android live Pi suite was established |

## Payload and lifetime bounds

| Bound | Value / enforcement |
| --- | --- |
| Guarded request JSON | 16 MiB; [transport constants](../../packages/core/src/transport.ts) |
| Bounded plaintext response where enforced by shared response/EHBP guards | 8 MiB; NEAR buffers until signature authentication |
| Encrypted/network response body | 32 MiB; owned HTTP framing additionally bounds headers/trailers and overhead |
| Whole provider request | Default/max 600 seconds; a smaller caller timeout applies; [run()](../../packages/core/src/provider.ts) |
| NEAR automatic selection | Direct discovery: up to 2 seconds within catalog refresh. When both routes compete, each gets at most 30 seconds or half the remaining request timeout, whichever is shorter. All Direct hosts share its budget. [Selection](../providers/nearai.md#discovery-and-diagnosis) |
| Tinfoil public direct discovery/appraisal | At most eight reachable candidates; 16 concurrent TCP probes, 3 seconds each; 120-second per-candidate cap; [selection](../../packages/tinfoil/src/public-session.ts) |
| Tinfoil v3 gateway selection | Up to eight sequential anonymous [replica picks](../../packages/tinfoil/src/replica.ts) within the route budget, 120 elapsed seconds each, 2 MiB per envelope; exclude at most seven prior 1–63 byte labels. No reseal or second send. |
| Tinfoil admission | Minimum of check +60 seconds, challenge +300 seconds and both witness timestamps +7 days; rechecked at dispatch/TLS handoff |
| Classic Tinfoil appraisal reuse | `appraisal=reuse` only: same route, model and policy, until 5 seconds before admission expiry; in memory, reusable only after a response body is read to a clean end with every frame authenticated; unavailable while its dispatch is unfinished; [selection](../../packages/tinfoil/src/public-session.ts) |
| Tinfoil classic immutable cache | 96 MiB / 128 entries; [cache](../../packages/tinfoil/src/public-build.ts) |
| Tinfoil v3 delivery | 64 MiB / 128 in-memory binary artifacts; [public proofs](../../packages/tinfoil/src/v3-cache.ts) use 8 engine, 8 guest and 64 witness slots of up to 512 KiB each in memory and on disk, plus one 512 KiB staging slot, an empty lock file and a REST backoff time (at most one hour per response). Writers wait up to 100 × 10 ms on lock contention. Old numbered staging slots (up to 8) are ignored, not removed while potentially in use. Collisions evict hints, not policy. The [discovery path](../../packages/tinfoil/src/v3-artifacts.ts) checks at most 8 releases from 100 tags. |
| [NEAR AMD KDS](hardware-policy.md#amd-sev-snp) | VCEK: 16 KiB, 1 hour; Turin CRL: 64 KiB, 1 minute. Earlier signed expiry wins. Separate store with the same size, selector and fallback limits as Intel. One 429 retry for a decimal `Retry-After` of at most 15 seconds, within the appraisal deadline |
| [Intel TDX collateral](hardware-policy.md#intel-tdx) | 1 hour or earlier signed expiry; 1 MiB per body, 8 MiB response file, 128 recorded selectors, two 64 KiB receipt files. Bodies can be evicted; floors cannot. [Fresh only](commands-settings.md) for additional selectors, or for all selectors without POSIX ownership checks or built-in SQLite |
| NVIDIA local verifier | One worker per GPU, at most eight per process; 120 seconds and 256 MiB JavaScript heap each; [verifier](../../packages/core/src/nvidia-verifier.ts) |
| NVIDIA reference-manifest cache | 1 hour / 8 MiB, filled only from runs NVIDIA's verifier accepted; [verifier](../../packages/core/src/nvidia-verifier.ts) |
| NVIDIA OCSP | [One eight-GPU sample](../evidence/client/2026-12-18-intel-pcs.md#nvidia-ocsp) made 72 requests for 14 certificates. Each check has its own nonce; the HTTP bridge cannot reuse a response by certificate alone |
| Chutes admission | Minimum of invocation-token expiry and fresh challenge +60 seconds; rechecked after hooks/encryption. One evidence `Retry-After` wait per request, only if 15 seconds of token life would remain |
| Privatemode bootstrap/admission | 60 seconds; isolated worker disposed on cancellation/error; network/decrypted chunks use backpressure |

Unsupported request fields, hosted tools, transport overrides and remote media are rejected after Pi payload hooks. Inline base64 PNG/JPEG/WebP/GIF is the allowed image form. Requests cannot enable provider storage (`store` may only be false). Every text/tool output crosses signature or encrypted-frame authentication before exposure. Limits address memory/availability, not output correctness.

## Errors, retries and cancellation

Direct owned transports send once and reject redirects, reconnects and resends. Chutes invocation owns its WebPKI socket so HTTP 421 cannot trigger a runtime resend. The Tinfoil router also sends once: a key rotation ends the dispatch. Pi provider retries are disabled; fixed terminal error codes also suppress Pi 1.0.4 turn/summarization retry paths. A host failure's status class goes only in status, never in the error message, so it cannot match Pi's retry patterns. [safeFailure()](../../packages/core/src/provider.ts).

Cancellation aborts local work/readers and disposes sessions, keys and verifier workers. A local acknowledgement or live-delta abort does not measure remote generation-stop timing. Availability, truthful billing, traffic analysis, output correctness and local compromise remain outside the [security boundary](../../SECURITY.md).
