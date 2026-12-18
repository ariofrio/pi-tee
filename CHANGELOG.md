# Changelog

## Unreleased

### Added

- Four separate Pi extensions: NEAR AI, Tinfoil, Chutes and Privatemode, with native API-key login, discovery, tools, reasoning, usage and cancellation. Packages remain unpublished. [Provider guide](docs/providers.md).
- Tinfoil public direct workers for Gemma 4 31B, DeepSeek V4.1 Flash and GLM-5.3, plus a DeepSeek/GLM billing-relay fallback. Fresh public release/runtime/key, CPU and serving-GPU checks precede inference; direct is preferred. [Serving contract](docs/contracts/tinfoil-public-builds.md).
- Hash-checked local WASM verifiers, isolated workers, owned TLS transport and six desktop Node/Bun host checks; no user-installed compiler/container. Android emulator results have a narrower credential-free scope. [Support](docs/reference/support-limits.md), [evidence](docs/evidence/README.md).
- Opt-in `appraisal=reuse` lets Tinfoil public direct and gateway requests reuse an accepted worker appraisal for the same route, model and policy until five seconds before its admission expiry, skipping about 2–5 seconds of appraisal. Each request still gets its own transport, sealed to the worker's HPKE key, and sends once; an appraisal becomes reusable only after its dispatch reads a complete, authenticated response, and is unavailable while that dispatch is unfinished. Reused requests carry no fresh challenge, GPU or revocation check of their own. [What it weakens](docs/reference/policy.md#appraisal-reuse).

### Changed

- NVIDIA's local GPU verifier downloads each signed reference manifest once per run and reuses manifests from accepted runs for an hour; signatures and OCSP revocation are still checked on every appraisal. An eight-GPU appraisal makes 72 collateral requests instead of 88. [Limits](docs/reference/support-limits.md).
- NVIDIA's local verifier appraises each GPU in its own worker, at most eight at once, so eight-GPU Tinfoil workers verify in about 1–2 seconds instead of 7–10, at the cost of about 250–470 MB more peak memory. Any GPU's failure still fails the whole appraisal.
- Tinfoil public workers start local GPU verification while the CPU and release chain is checked, and use its verdict only after that chain authenticates the GPU evidence. NVIDIA's services can receive collateral requests for a worker that is then rejected. [Serving contract](docs/contracts/tinfoil-public-builds.md#gpu-channel-and-reset-contract).
- SEV-SNP floors follow [AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html) and [AMD-SB-3061](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3061.html).
  - **New minima.** Genoa needs SNP SPL `1e` and microcode `5b`. Turin needs SNP `08` and microcode `76`.
  - **Build and ABI.** These now come from the bulletins' firmware versions: Genoa 1.58 build 4, Turin 1.58 build 10. AMD restarted the build count at ABI 1.58, so the old Genoa minimum of build 21 had marked SB-3059's own firmware below floor.
  - **Effect on Tinfoil.** Tinfoil's sampled Turin GLM-5.3 workers now rate H2 instead of H1. Its Genoa router is below the new floors, but its route stays H3.
  - **Effect on Privatemode.** The Coordinator diagnostic still reports below floor, now because of its pre-SB-3061 microcode.
  - **Availability.** No route's availability changed. The helper was rebuilt reproducibly. [Floors](docs/reference/hardware-policy.md#amd-sev-snp), [record](docs/evidence/client/2026-11-22-amd-sev-snp-floors.md).
- `PI_TEE_POLICY` uses four named trust positions and explicit thresholds. The default is `public-builds,egress=metadata`; route admission checks every axis and compares code, host, GPU and handling. Build reproduction/pinned review remain unsupported. [Policy and migration](docs/reference/policy.md).
- NEAR direct discovers matching tool-chat catalog/registry endpoints. NEAR/Chutes establish fresh H1/H2 locally while remaining A3/G3/X3; optional NEAR GPU diagnostics never gate admission or contact NRAS, and GPU evidence that reaches the SDK is rejected locally instead of using its NRAS default. Privatemode remains A2/H3/G3/X3 under exact hard-pin or explicit logged-CDN manifest admission.
- Tinfoil platform authority is the exact `cvmimage` platform-release workflow; strict v2 references require an authenticated same-release classic companion. Genoa H2 retains publisher minima/production checks; Intel OutOfDate public workers remain unavailable. NRAS authenticates device/overall tokens under the same GPU gates.
- NEAR's gateway route keeps NEAR's SDK protocol but owns its connection: gateway evidence, model evidence, the sealed request and its signature share one TLS socket to the quote-bound key, instead of a new SDK connection per request. The route now runs under Bun. [NEAR routes](docs/providers/nearai.md#routes-and-admission).
- Chutes encryption is checked in CI against Chutes' own browser test client, fetched by commit and hash: the two clients' requests are equivalent and their streamed responses interoperate. The runtime keeps its Noble implementation. [Chutes content](docs/providers/chutes.md#content-and-metadata).
- The Tinfoil router no longer uses Tinfoil's SDK. pi-tee appraises it under a fresh nonce with revocation, firmware floors and its public release workflow, then sends once over its attested keys. It remains A3/H3/G3/X3. [Router](docs/providers/tinfoil.md#router).
- User guides, policy/hardware reference and maintainer procedures now have separate homes. Dated investigations/reviews keep their scopes, verdicts and compatibility links; verifier rationale lives beside code. The comment-only Go update includes a rebuilt CI artifact/pin, without changing verifier logic.

### Fixed

- The Chutes route works again. Chutes' guest attestation service now signs its evidence body with the quote under `quote` instead of `tdx_quote` ([sek8s v1.5.0](https://github.com/chutesai/sek8s/commit/a526aef429)), and every instance was rejected as `TEE_ATTESTATION_REJECTED`. Exactly one of the two names must bind the appraised quote; all other checks are unchanged. [Observation](docs/evidence/providers/2026-11-20-chutes-privatemode-drift.md).
- Privatemode reports a presented manifest or policy closure that differs from the admitted pin as `TEE_WORKLOAD_PIN_REJECTED`, and an unsupported platform as `TEE_CPU_POLICY_REJECTED`, instead of `TEE_ATTESTATION_REJECTED`. Privatemode's v1.64.0 manifest (2026-11-14) is still rejected under the shipped v1.58.0 pin. [Observation](docs/evidence/providers/2026-11-20-chutes-privatemode-drift.md).
- Tinfoil workload releases tagged with SemVer build metadata, such as DeepSeek's per-GPU `v0.0.10+b200`, are authenticated through the same release workflow instead of failing discovery (`TEE_WORKER_DISCOVERY_UNAVAILABLE`) and identity (`TEE_PUBLIC_BUILD_REJECTED`). Pre-release and other tags remain rejected. Current public releases still fail the runtime profile, and SEV-SNP workers the pinned OVMF, so the direct and gateway routes stay unavailable. [Release drift](docs/evidence/tinfoil/2026-11-07-release-drift.md).
- The Tinfoil router route works again. Router releases since v0.0.156 (2026-10-12) sign an extra `firmware` member naming the SEV-SNP OVMF their measurement was computed with, and the helper's strict predicate decoding rejected every one of them as `TEE_PUBLIC_BUILD_REJECTED`. The member is now decoded strictly and ignored by router appraisal, which already takes the measurement from the authenticated release. Direct workers still recompute the launch digest with the pinned OVMF. [Router record](docs/evidence/tinfoil/router-appraisal.md#2026-11-07-signed-firmware-member).
- `npm run smoke:near-gpu` appraises CPU evidence under the direct route's own Intel policy and reports each endpoint's Intel status and host level. Since it began checking any discovered model, it had demanded `UpToDate` and failed with `policy.tcb_status_not_allowed` on the `OutOfDate` (H2) Qwen endpoints; route admission is unchanged. [Live result](docs/near-direct-discovery.md#gpu-evidence-smoke-2026-10-10).
- Preserve native credential selection across all four extensions; reject ambiguous Privatemode attestation-field aliases and manifest/policy mismatches before inference.
- Guard final post-hook payload/model/endpoint/authentication; bind actual sockets/recipient keys, bound memory/time and reject forged output, reconnects and unwanted resends. Chutes' owned invocation socket cannot replay HTTP 421.
- Status names why a host failed with its HTTP status and a fixed class (rate-limited, upstream unavailable, evidence unavailable, request refused, connection failed), never provider text. Terminal codes thrown during dispatch, such as a rejected Tinfoil wire status, now surface instead of `TEE_REQUEST_FAILED`. [Diagnosis](docs/quick-start.md#diagnose-a-blocked-request).
- Pi's thinking level now takes effect on NEAR, Chutes and Tinfoil reasoning models whose hosts ignored it. Qwen3.8, Qwen4 35B A3B, GLM-5.2, GLM-5.3, Kimi-K3, Kimi-K3.1-Pro and Inkling 2 Small and Mini receive their own effort names, so "high" selects each model's own high. On the always-thinking GLM-5.3 and Kimi-K3.1-Pro, and on Inkling 2 Small and Mini, whose template ignores the on/off switch and thought at its default high effort, "off" selects the lowest effort; Chutes' DeepSeek-V4-Flash-0731 receives a top-level effort; other reasoning models switch thinking off at "off", which several otherwise enable by default, and on at any other level. Effort values that some models refuse are no longer sent. [Thinking levels](docs/providers.md).
- Correct documentation facts/links and reconcile anonymous versus credentialed provider evidence. Document Privatemode runtime-added gateway headers and the cost of Tinfoil per-request cache salts. Local Markdown links are checked in CI.

### Security and limits

- These extensions protect their own dispatches; whole-session protection and independent approval remain unestablished. Local code, named public publishers/manufacturers, and weaker routes' explicitly admitted provider/host trust remain required. [Security boundary](SECURITY.md).
- Gateways can receive credentials/routing metadata while bodies stay encrypted. Tinfoil relay frame-boundary truncation and same-worker request replay can affect completeness/billing. Fresh per-request cache salts defeat cross-turn prompt caching and can increase prefill cost. [Exact disclosures](docs/providers.md).
- Validation is scoped to its commit, lock, route, runtime and sampled population. Private/raw evidence and live inference are separate from ordinary CI. [Evidence index](docs/evidence/README.md).

### Removed

- `sdk`/`approved` policy names and provider-specific policy/route environment variables: migration errors replace aliases. Old native/Docker setup commands and the retired platform authority are not current options.
- The unreachable hand-pinned Gemma Tinfoil worker transport and its profile. The `direct` route option already selects the public-build direct route.

## Earlier development history

The complete [pre-release development chronology](docs/archive/changelog/pre-release-development.md) is preserved, including failures and superseded implementations. No release dates or versions have been invented. On release, freeze its section and start a fresh Unreleased; move older released sections verbatim to version/year archives with a linked index when length warrants it.

Written by Codex.
