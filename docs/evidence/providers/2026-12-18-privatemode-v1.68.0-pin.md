# Privatemode release admission and v1.68.0 snapshot, 2026-12-18

The default now requires a [public immutable release and verified release attestation](../../providers/privatemode.md#manifest-admission). The v1.68.0 snapshot is for opt-in hard-pin only. The SDK stays at `privatemode-ai@1.58.0` (Contrast 1.24.1).

The [2026-11-20 record](2026-11-20-chutes-privatemode-drift.md) found the route rejected under the v1.58.0 pin because Privatemode had deployed v1.64.0. The owner approved v1.64.0, but Privatemode had since replaced it with v1.65.0, v1.66.0, v1.67.0 and v1.68.0. A v1.64.0 pin would therefore still have been rejected.

## Manifest identity

Fetched 2026-12-18 08:32 UTC from Daneel (Linux x86_64).

| Source | SHA-256 | Size | Date |
| --- | --- | --- | --- |
| [CDN manifest](https://cdn.confidential.cloud/privatemode/v2/manifest.json) | `3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587` | 7,283 bytes | `Last-Modified: Wed, 16 Dec 2026 13:46:10 GMT` |
| [v1.68.0 release asset](https://github.com/edgelesssys/privatemode-public/releases/tag/v1.68.0) | the same; byte-identical | 7,283 bytes | release published 2026-12-16 14:01 UTC |
| [v1.64.0 release asset](https://github.com/edgelesssys/privatemode-public/releases/tag/v1.64.0) | `d63eb5cf91cb3079fe25a848573a4d0e9d869f462dab4f71fd02bdb372f8e833` | 5,994 bytes | 2026-11-14 |
| Previous shipped pin, v1.58.0 | `384a2137e534357d74392bf3940373ff49d309d91551376b5a7f828e372af42b` | 6,096 bytes | 2026-10-02 |

The intermediate releases' manifests were v1.65.0 `abb3e079…`, v1.66.0 `28bf838e…` and v1.67.0 `712df407…`. The GitHub release is not an independent approval: as for v1.58.0, the pin trusts Privatemode's own publication. The [release notes](https://docs.privatemode.ai/release/) for these releases list output watermarking with bounded sampling parameters (v1.65), Contrast 1.27.0 (v1.66), Contrast 1.28.1 and vLLM 0.34.0 (v1.67), and a DeepSeek-V4.1-Flash preview (v1.68).

## Changes from v1.58.0

All three manifests have the same field set. The policy hashes, launch measurements and seedshare owner key are new; the guest policy and the AMD and Intel platform identities are unchanged except for one added TDX platform.

| Field | v1.58.0 | v1.64.0 | v1.68.0 |
| --- | --- | --- | --- |
| Policies | 8, namespace `continuum-0a7a47` | 8, all new hashes, `continuum-13d78c` | **9**, all new hashes, `continuum-f5ee7a`; adds `workload-deepseek-v4-1-flash` |
| Policy SANs | every policy includes `*` | `*` dropped; the secret service keeps its `*.secret-service-headless…` name | as v1.64.0 |
| Seedshare owner key, SHA-256 of the DER | `4dd60684dc6430c4…` | `5481d6803f662958…` | `632fc167b37c8a61…`, RSA 4096 |
| SNP launch measurement | `766d0593…` | `a25667a5…` | `1b90206d0893cd17…` |
| SNP minimum TCB: bootloader, TEE, SNP, microcode | 12, 0, 28, 88 | 12, 0, 30, 88 | 12, 0, **30**, **91** |
| SNP minimum mitigation vector | 15 | 1023 | 1023 |
| SNP product, 4 chip IDs, guest policy (ABI 1.58, debug off, SMT off, single socket), platform info, APEIP | Genoa | unchanged | unchanged |
| TDX reference values | 1: MRSEAM `ab62561a…`, 3 PIIDs, MRTD `a7568bf0…` | 1: same MRSEAM/PIIDs, MRTD `4cbcbc26…`, RTMR1–2 changed | **2**: the first as before with MRTD `30d33f01…` and new RTMR1–2. The second has the same MRTD and RTMRs, a different TDX module (MRSEAM `eddfa0c1750b39ba…`) and one new platform (PIID `a524f8dfc71f2003…`) |
| TDX minimum TCB evaluation data number, XFAM, optional host features | 21; `e702060000000000`; none required | unchanged | unchanged |

- **New key recipient.** The DeepSeek-V4.1-Flash workload is admitted to the deployment and counts among the recipients of the shared deployment secret, like the other workloads outside the chosen model. pi-tee's catalog still exposes only `glm-5.3`, `glm-5.3-flash` and `gpt-oss-120b`.
- **New seedshare owner key.** As with the v1.58.0 key, the public bytes do not identify who holds it. A holder with access to the Coordinator's ConfigMaps can recover seed-derived state and force manifest changes through recovery. A hard-pinned client rejects any such change.
- **New TDX module.** The second MRSEAM was not mapped to a published Intel TDX module release. The manifest admits it under the same Intel collateral minimum, evaluation data number 21.
- **Firmware minima.** Privatemode's SNP microcode minimum, 91 (`5b`), now equals pi-tee's Genoa floor from [AMD-SB-3061](../client/2026-11-22-amd-sev-snp-floors.md). Its SNP minimum, 30 (`1e`), equals the AMD-SB-3059 floor. These are manifest requirements for Contrast admission inside the deployment; pi-tee's own floors are unchanged.

## Release verification

The [v1.68.0 bundle](https://api.github.com/repos/edgelesssys/privatemode-public/attestations/sha256:3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587) and [v1.67.0 release](https://github.com/edgelesssys/privatemode-public/releases/tag/v1.67.0) both verified in the [native helper](../../../tools/github-release-verifier/README.md). The v1.68.0 statement binds `pkg:github/edgelesssys/privatemode-public@v1.68.0`, [annotated tag object 9cac3f6](https://api.github.com/repos/edgelesssys/privatemode-public/git/tags/9cac3f6358267c7542e144b1e059a4734e27d3de) (points to [commit 75a943a](https://github.com/edgelesssys/privatemode-public/commit/75a943aecde87ce657afc4e62227fb244f591cd9)), release ID `484893506` and the manifest digest above. [Public release metadata](https://api.github.com/repos/edgelesssys/privatemode-public/releases/tags/v1.68.0) matched and reported `immutable: true`, `draft: false`. Digest lookups for v1.58.0 and v1.64.0 returned 404. No public transparency log, build provenance, rollback prevention or independent approval is inferred.

The [Go 1.26.6 build](../../../scripts/build-wasm-verifiers.mjs) produced uncompressed SHA-256 `4767b2676ae85d94f739534437aad042608f80545187d5dda986386574b404d0` for the [release verifier](../../../packages/privatemode/src/release-artifacts.ts). The [independent CI rebuild](https://github.com/ariofrio/pi-tee/actions/runs/50385952796/job/155450972439) at [4421593](https://github.com/ariofrio/pi-tee/commit/4421593539ce7aaae6b5392479fe638be280dc61) matched the uncompressed module, pins and notices. The shipped CI archive has SHA-256 `eb6415b0d0c168ff1ac4b62bd1f8348bea873a50addfabbc0f52625bbf905900`. The [general CI jobs](https://github.com/ariofrio/pi-tee/actions/runs/50385952749) passed. The separate live NVIDIA fixture check failed before verification, also on [the base commit](https://github.com/ariofrio/pi-tee/actions/runs/50285516659); it is not evidence about Privatemode. On Node 24 the packaged WASM accepted the v1.68.0 bundle and a fresh read of the owner-only digest cache without a second API lookup; changing the cached release to mutable caused rejection. [Synthetic-chain tests](../../../tools/github-release-verifier/main_test.go) cover the signature, certificate, SAN, RFC 3161 timestamp, predicate and subject bindings.

The [schema guard](../../../packages/privatemode/src/manifest-schema.ts) accepted v1.58.0, v1.64.0, v1.67.0 and v1.68.0 unchanged. It narrows the accepted shape to known fields and types rather than assuming [Contrast 1.24.1](https://github.com/edgelesssys/contrast/tree/v1.24.1/internal/manifest) enforces extensions such as the newer minimum API version or alternative RTMR0 values. [Tests](../../../tests/privatemode-release.test.ts) reject such changes before bootstrap and check that logged-CDN rejects them before journaling. They also exercise concurrent cold lookups during reservation renewal and quota reset, and kill a discovery process to check that the lock is released without losing the cooldown. Prior anonymous visibility is [trusted local state](../../providers/privatemode.md#manifest-admission), not a claim in the signed statement.

## Default release-attested request

On 2026-12-18 20:50–20:51 UTC, one native Pi CLI request on [ad1e51a](https://github.com/ariofrio/pi-tee/commit/ad1e51a) plus this implementation ran with an empty evidence cache and no manifest overrides. It used the same isolated stored-key harness, policy, SDK, model and runtime described below. The locally verified source was [v1.68.0](https://github.com/edgelesssys/privatemode-public/releases/tag/v1.68.0), SHA-256 `3eff7d79…`, and the Coordinator matched. Result: `sdk-accepted`, `privatemode-mesh`, A2/H3/G3/X3, SNP Coordinator `19/11/01` build 4 meeting the Genoa floors. `gpt-oss-120b` stopped normally with the marker `PI_TEE_OK`, 4,052 input and 24 output tokens. This checks one deployment and request, not other models or runtimes.

## Earlier hard-pin request

Client: main [46f862f](https://github.com/ariofrio/pi-tee/commit/46f862f) plus the local snapshot update, before the release mode was implemented. Locked dependencies; Node 24.22.1 on Linux x86_64; Pi 1.0.4; policy `trust-provider-and-host,code=fixed-private`; default hard pin with no manifest override.

One native Pi CLI request was made to `gpt-oss-120b` at 2026-12-18 08:39 UTC. It used a one-request harness derived from the basic step of [the Pi harness](../../../scripts/live-pi.ts): isolated stored-key login, an invalid environment key to check stored-key precedence, the synthetic prompt `Reply with exactly PI_TEE_OK.` and a 256-token output cap.

| Check | Result |
| --- | --- |
| Admission | `sdk-accepted` on `privatemode-mesh`, A2/H3/G3/X3 |
| Manifest | Coordinator presented exactly the pinned bytes: `3eff7d79…`, source `pi-tee:privatemode/v1.68.0` |
| SDK 1.58.0 verifier | Authenticated the Coordinator, its policies and the mesh CA, and completed the secret exchange. No SDK change is needed for this deployment |
| Coordinator diagnostic | SNP, CPUID `19/11/01`, build 4: **meets** pi-tee's Genoa floors. On 2026-11-22 the v1.64.0 Coordinator was below the microcode floor. This remains diagnostic; serving workers are still H3 |
| Completion | `stop`, marker `PI_TEE_OK`, usage 4,052 input and 19 output tokens |

This qualifies one request on one runtime. The Node 26 and Bun Pi suites, the three-model sweep and the authenticated negatives in the [validation record](privatemode-validation.md) were not rerun against v1.68.0.

No credential, invocation token, quote or provider response is recorded here. The transport limits Privatemode to one attestation, one secret exchange and one inference request. NRAS was not contacted.
