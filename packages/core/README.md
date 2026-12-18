# pi-tee-core

Shared enforcement library for Pi provider extensions; not an extension and imports no provider SDK. Tested with Pi 1.0.4 and the locked dependency set. User-facing [security model](https://github.com/ariofrio/pi-tee/blob/main/docs/security-model.md) and [policy reference](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/policy.md) define semantics.

| API group | Symbols / adapter responsibility |
| --- | --- |
| Policy and admission | `parsePolicy`, `assessRoute`, `weakestRoute`, `compareRoutes`, `isolationLevel`: record only established levels, with isolation report-only; count all plaintext/key recipients |
| Native provider | `createTeeProvider`, `TeeRouteDefinition`, `SdkTransport`: content-free candidate appraisal, owned transport/disposal, catalog publication and status; `parallelRoutes` appraises independent routes together, preserving registration order on ties. A `fallbackFor` dependency keeps appraisal sequential and skips the fallback if its preferred route qualifies |
| [Ratings](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/ratings.md) | `discoverRatings`: live catalog IDs and independent prompt-free route appraisals, including fallbacks. No transport is returned. |
| Payload/output | `guardChatFetch`, `authenticateResponse`: guard final converted payload after hooks; authenticate bounded output before exposing text/tools |
| Owned TLS | `pinnedTlsFetch`, `webPkiTlsFetch`: actual-socket binding versus disclosed WebPKI metadata recipient, TLS 1.3 and one request |
| Hardware rating | `rateAuthenticatedTdxHost`, `rateAuthenticatedSnpHost`, `tdxMeetsFloors`, `snpMeetsFloors`: call only after manufacturer authentication; these helpers do not authenticate evidence or establish freshness |
| Intel collateral | `IntelPcs`: one instance per appraisal; commit only after the verifier authenticates every input. [Bounded storage and rollback checks](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/hardware-policy.md#intel-tdx) apply per recorded selector. Without POSIX ownership checks, built-in SQLite or room for a new receipt, fetch fresh. Neither path replaces quote verification |
| SEV-SNP authentication | `appraiseSnpReport`, `runSnpReportVerifier`: [Cached AMD KDS inputs](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/hardware-policy.md#amd-sev-snp), with independent CRL authentication before the packaged verifier checks each report. A revoking CRL advances its floor; an unbound VCEK is not saved. Callers still check nonce and report-data binding |
| GPU verification | `runNvidiaVerifier`, `runNrasVerifier`, `checkGpuAppraisal`, `rateGpuAppraisal`: same mode/coverage/floor rules; remote verdict alone cannot establish admission |
| WASI/reporting | `runWasiCommand`, `formatProviderReport`: bounded isolated verifier execution; content-free trust/gap/selection reports |

Potential levels and catalog flags only filter discovery. Native dispatch rechecks policy epoch/expiry; losing sessions are disposed. Non-public routes require explicit ratings; legacy public-profile registration remains for local integrations. Custom adapters are trusted local code. [Interface rationale and source links](https://github.com/ariofrio/pi-tee/blob/main/docs/design/architecture.md), [runtime limits](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/support-limits.md).

The package ships hash-checked NVIDIA and SEV-SNP WASM, with third-party notices for [NVIDIA's verifier](wasm/THIRD_PARTY_LICENSES.txt) and [the SEV-SNP verifier](wasm/SNP_THIRD_PARTY_LICENSES.txt). [Live NVIDIA collateral checks](https://github.com/ariofrio/pi-tee/blob/main/tools/nvidia-verifier/README.md#checks) exercise fresh GPU reports, not CPU or workload admission. [Build/reproducibility procedure](https://github.com/ariofrio/pi-tee/blob/main/docs/procedures/verifier-builds.md). Protecting a dispatch does not establish whole-session protection or independent approval.
