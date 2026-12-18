# Tinfoil router appraisal

Observed 2026-10-09 from macOS on Node 26.10 against the branch that replaced Tinfoil's SDK on the router route. The route-wide rating stays A3/H3/G3/X3; this record covers only the router component.

## What the SDK did not check

Tinfoil's `SecureClient` 1.2.2 appraised the router from a prebuilt attestation bundle carrying no client nonce. It authenticated the router's signed tag but not its build workflow or runner, did not apply pi-tee's firmware floors, and on an EHBP key-configuration mismatch re-attested and resent the same request once.

## Live observations

- Tinfoil's router inventory for SEV-SNP lists more than one host. pi-tee pins only `inference.tinfoil.sh`, the SDK's own base URL.
- `inference.tinfoil.sh/.well-known/tinfoil-attestation?nonce=…` returned v3 evidence bound to the client's fresh nonce: AMD Genoa SEV-SNP, `tinfoilsh/confidential-model-router` v0.0.155.
- The bundled helper accepted it in `--router` mode with the document's AMD revocation list and the production platform policy. Microcode is below pi-tee's local Genoa floor and above the publisher minimum, so the component rates H2.
- The router code's Sigstore bundle names the public `tinfoil-release-publish.yml` workflow at `refs/tags/v0.0.155` on GitHub-hosted runners. The same bundle is rejected as a model publisher, and model bundles are rejected in router mode ([router tests](../../../tools/tinfoil-public-build/router_test.go)).
- The live TLS certificate's SPKI SHA-256 equals the attested `tls` key, so TLS terminates at a holder of the key the appraised guest's report binds. The client cannot tell whether that private key also exists elsewhere.
- One synthetic `gpt-oss-120b` request through `createTinfoilProvider({ route: "router" })` completed with `stop`, after a fresh appraisal, sealed to the attested HPKE key over that pinned TLS.

## 2026-11-07: signed firmware member

From 852279d, every router appraisal failed with `TEE_PUBLIC_BUILD_REJECTED`. `inference.tinfoil.sh` served `tinfoilsh/confidential-model-router` v0.0.171 on SEV-SNP. The helper's router mode returned `TEE_PUBLIC_BUILD_BINDING_REJECTED` from [`codePredicate()`](../../../tools/tinfoil-public-build/release.go): the signed `snp-tdx-multiplatform/v1` predicate carried an unknown `firmware` member, `{"sev_snp":{"type":"ovmf","version":"v0.0.4","sha256":"78c89017…c1c4"}}`. Router releases from [v0.0.156](https://github.com/tinfoilsh/confidential-model-router/releases/tag/v0.0.156) (2026-10-12) onward carry it; v0.0.155 did not. Tinfoil's own verifier reads only the measurement and shape members.

Router mode never recomputed the launch digest: the authenticated release fixes the measurement, whatever firmware it was computed with. Decoding the member strictly therefore admits no new signer, release or measurement. After the change, fresh evidence from the same release passed `--router` with H2, and `kimi-k3-1-pro` and `deepseek-v4-1-flash` requests under `trust-provider-and-host` each completed through the router with `stop` on Node 26.10.

## 2026-11-20: development-endorsed router machine

At 64e86da every router appraisal failed with `TEE_PUBLIC_BUILD_REJECTED`, for every model. `inference.tinfoil.sh` served router [v0.0.179](https://github.com/tinfoilsh/confidential-model-router/releases/tag/v0.0.179) on SEV-SNP from a Genoa chip whose ID begins `f5ae5e21401c0939`; on 2026-11-07 it began `1af1aa6c1f56037a`. In router mode the helper returned `TEE_CPU_POLICY_REJECTED` from [`snpArtifactPolicy()`](../../../tools/tinfoil-public-build/release.go). The signed [platform-v0.1.15](https://github.com/tinfoilsh/cvmimage/releases/tag/platform-v0.1.15) endorsements map that chip to `amd-genoa-dev`, and pi-tee then admitted only `-prod` policies. Tinfoil endorsed the chip as `amd-genoa-dev` in [cvmimage 0545b3a](https://github.com/tinfoilsh/cvmimage/commit/0545b3a769df4d73db25f4a7e25e8f4a9f44bf6a) (2026-11-13), first released in platform-v0.1.14 the same day. The earlier checks all passed: envelope, code and platform signatures, both freshness witnesses and the AMD certificate chain with its revocation list. `amd-genoa-dev` differs from `amd-genoa-prod` only in requiring SMT disabled. A local build that relaxed only the policy-name check accepted the same evidence at H1.

## 2026-12-18: router policy comparison

Eight fresh challenges returned router [v0.0.190](https://github.com/tinfoilsh/confidential-model-router/releases/tag/v0.0.190) on the same Genoa chip (`f5ae5e21…`). The helper authenticated [platform-v0.1.20](https://github.com/tinfoilsh/cvmimage/releases/tag/platform-v0.1.20). The published classic endorsement files from [platform-v0.1.14](https://github.com/tinfoilsh/cvmimage/releases/tag/platform-v0.1.14) through platform-v0.1.20 inclusive all map that chip to `amd-genoa-dev`. In each, the only difference from `amd-genoa-prod` is `platform_info.smt_enabled`: false instead of true. This cross-release comparison used release assets, not seven live attestations.

The reported and launch SNP SPL was `0x1b`, microcode SPL `0x58`, and firmware API `1.55`. These are below the [November 22 Genoa floors](../client/2026-11-22-amd-sev-snp-floors.md) of `0x1e`, `0x5b` and `1.58`. The publisher minima still passed. That gives the router component H2, not the H1 observed with the earlier floors in November.

The [router rule](../../providers/tinfoil.md#router) now admits a SEV-SNP `-dev` policy only if it is no weaker than the canonical `-prod` policy for the authenticated CPU family in the same release. The [CPUID table](../../../tools/tinfoil-public-build/release.go) selects both policy names. [Regression tests](../../../tools/tinfoil-public-build/policy_test.go) reject matching alias pairs and missing production policies on both firmware paths. [Projection tests](../../../tools/tinfoil-public-build/platform_test.go) reject v2/classic mismatches between `2^53` and `2^53 + 1` for both launch and current mitigation masks. The rule does not pin this chip or change worker admission. The whole route remains A3/H3/G3/X3: only `trust-provider-and-host` with those thresholds admits it.

On Linux with Node 24.22.1 and the locked [client 57fd4f8](https://github.com/ariofrio/pi-tee/commit/57fd4f8b43cef635b425b88480f6d2854bf8c642), `npm run smoke:attestation` reported `amd-genoa-dev` and H2. A separate fresh [component appraisal](../../../packages/tinfoil/src/router.ts) requiring `host=current` returned `TEE_CPU_POLICY_REJECTED`. The [policy tests](../../../tests/tinfoil-router.test.ts) cover the route-wide H3 threshold; the [helper tests](../../../tools/tinfoil-public-build/policy_test.go) cover both local and publisher floors, weaker development policies and the worker exclusion.

The [live Pi suite](../../../scripts/live-pi.ts) passed with `gpt-oss-120b` under `trust-provider-and-host` through the router: native login and stored-key precedence, completion and usage, Unicode tool call and follow-up, reasoning and final text, and RPC cancellation at the response-consumption barrier. Cancellation establishes local acknowledgement, not when remote generation stopped.

The [independent Go 1.26.6 rebuild](https://github.com/ariofrio/pi-tee/actions/runs/50390289276/job/155466175907) of [57fd4f8](https://github.com/ariofrio/pi-tee/commit/57fd4f8b43cef635b425b88480f6d2854bf8c642) reproduced the uncompressed Tinfoil module (SHA-256 `2ca3b156469b5e23e8608ff0c5c17e763db0e0daf48f2c8c5bb1fccecc786289`). The CI gzip archive replaces the local compression of those same bytes. Node and Bun host tests passed on all six targets. The [workflow](https://github.com/ariofrio/pi-tee/actions/runs/50390289276) failed at NVIDIA fixture discovery on each target, as on the [branch base](https://github.com/ariofrio/pi-tee/actions/runs/50285516659). The [separate fixture-discovery fix](https://github.com/ariofrio/pi-tee/commit/f7675aa4aed30503e50031358986ddd027e3acca) was not part of this run. Locally, `npm run check:nvidia -- --collateral` passed with an existing private Hopper fixture, not newly discovered evidence. This check does not qualify serving GPUs.

## Limits

The router decrypts each request and forwards it to workers whose code, CPU and GPU evidence never reach the client. If `inference.tinfoil.sh` is served by several enclaves, the attestation request and the dispatch can reach different ones. A backend with different keys fails the pinned TLS or HPKE key and ends the dispatch with no resend; one sharing both keys is indistinguishable from the appraised guest. Reproduce with `npm run smoke:attestation`, which appraises the router without credentials or inference.
