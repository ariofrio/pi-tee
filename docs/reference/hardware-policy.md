# Hardware policy

These are client-enforced floors, checked against authenticated evidence. A signature proves authenticity, not that a firmware version meets the local policy. Code is authoritative; update this reference when floors change and requalify affected routes.

## Intel TDX

H1 requires `UpToDate`, a 16-byte SVN whose first components are at least `[3,1,2]` (remaining floor bytes zero), and both authenticated platform TCB/QE collateral evaluation editions at least 20. [TDX_SVN_FLOOR, TDX_COLLATERAL_FLOOR, rateAuthenticatedTdxHost()](../../packages/core/src/tdx-host.ts).

NEAR and Chutes can rate supported fresh `OutOfDate`, below-floor or unreadable-floor evidence H2. That never relaxes signature, freshness or key binding. Tinfoil's pinned Go verifier rejects Intel `OutOfDate` under every policy before rating; a permissive H threshold cannot make that path available.

For TDX, NEAR (direct, gateway and model) and Chutes use the quote's own PCK certificate chain (type 5); pi-tee does not send encrypted platform identifiers to retrieve a PCK. Both use [cached Intel inputs](../../packages/core/src/intel-pcs.ts) for standard TCB info per FMSPC, QE identity, PCK CRL per CA and the root CRL. The Privatemode SDK's permitted Intel GETs pass through the same cache; the SDK still owns verification and pi-tee does not add network destinations. Tinfoil replays collateral from the document offline and does not participate in this cache or its learned floors.

On access pi-tee refreshes after one hour or at the signed `nextUpdate`, whichever comes first. A refresh failure rejects appraisal. Relative to a fresh fetch, new revocations can go unseen for up to that hour; even newly fetched, still-valid signed collateral can lag Intel's latest data. Every quote is verified again, including signatures, validity and revocation.

For each recorded selector, pi-tee rejects a lower `tcbEvaluationDataNumber`, a lower CRL number or earlier issuance for the same resource even after expiry. Standard TCB info and each explicit edition selector for an FMSPC have independent responses and rollback floors: Intel can legitimately serve different editions concurrently. Caching changes neither the H1 minimum of 20 nor the minimum set by the admitted Privatemode manifest ([21 in v1.68.0](../../packages/privatemode/manifests/v1.68.0.json#L112)). The learned floors depend on [local state and clock](commands-settings.md); they cannot prevent first-use replay or rollback by the local account. When persistence is unavailable or a new selector exceeds the [receipt limit](support-limits.md), each appraisal fetches bounded inputs afresh for that selector and enforces the same signed validity and admission rules, without learning a persistent floor.

## AMD SEV-SNP

TCB components below use hexadecimal values; build and ABI are decimal. Both current and launch TCB must meet the local minima for H1, alongside publisher/manufacturer checks.

| CPUID family/model/stepping | Minimum firmware build / ABI | Minimum TCB |
| --- | --- | --- |
| `19/11/01` Genoa | 4 / 1.58 | bootloader `07`, TEE `00`, SNP `1e`, microcode `5b` |
| `19/11/02` Genoa-X | 4 / 1.58 | bootloader `07`, TEE `00`, SNP `1e`, microcode `5b` |
| `1a/02/01` Turin | 10 / 1.58 | FMC `01`, bootloader `01`, TEE `01`, SNP `08`, microcode `76` |

SNP and microcode minima are those of [AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html) and [AMD-SB-3061](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3061.html) (2026-11-10). The microcode SPL is the low byte of AMD's microcode revision, the pairing [AMD-SB-3027](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3027.html) publishes. Build and ABI are checked separately, so both come from the bulletin's SEV firmware version (Genoa `1.3A.4`, Turin `1.3A.0A`): AMD restarted the build count at ABI 1.58. A publisher minimum that is stronger in either field still applies. [Floor record](../evidence/client/2026-11-22-amd-sev-snp-floors.md).

NEAR SEV-SNP evidence has no publisher minimum. The [SEV-SNP report verifier](../../tools/snp-report-verifier/README.md) rejects anything below a hard minimum: Turin C1 only, firmware ABI 1.58, and FMC `01`, bootloader `01`, TEE `01`, SNP `04` and microcode `51` in reported, current and launch TCB. These are the AMD-SB-3019/3020/3027 floors pi-tee required before 2026-11-22. It also requires AMD signatures and CRL, a VCEK bound to the chip and reported TCB, and a VMPL0 guest without debug or migration agent on non-provisional firmware. Evidence between the hard minimum and the floors above rates H2. [rateAuthenticatedSnpHost()](../../packages/core/src/snp-report.ts).

NEAR shares [AMD KDS inputs](../../packages/core/src/amd-kds.ts), never an appraisal. Only authenticated bytes enter the [disk cache](commands-settings.md). On use, pi-tee refreshes a VCEK per chip and reported TCB after one hour, and the Turin CRL after one minute, or at earlier signed expiry. A new revocation can therefore take up to one additional minute to appear compared with a fresh fetch. A failed refresh, an earlier issuance or a lower CRL number for a recorded selector rejects appraisal. The [packaged verifier](../../tools/snp-report-verifier/README.md) authenticates the CRL independently. An authenticated CRL advances its rollback floor even if it revokes the ASK and the report fails. The client persists a VCEK only after the report passes, including chip and TCB binding, and rechecks the CRL floor before acceptance.

[Go CPU enforcement](../../tools/tinfoil-public-build/main.go), [shared SNP diagnostics](../../packages/core/src/cpu-floors.ts). Tinfoil SEV-SNP H2 retains publisher-signed minima, AMD signatures/CRL, nonce/endpoint binding and a non-debug, non-migratable VMPL0 guest with non-provisional firmware. Workers require production machine policies; the [router exception](../providers/tinfoil.md#router) changes only the machine-label rule. The pinned SNP OVMF identity belongs to the [serving contract](../contracts/tinfoil-public-builds.md). Privatemode Coordinator diagnostics do not establish serving-worker freshness or raise the route above H3.

## NVIDIA GPUs

For G1, every serving device must authenticate with fresh nonce-matching signed evidence, good certificate/reference revocation, secure boot, debug disabled, distinct identity, complete serving count and CPU-hashed evidence.

| Hardware model | GPUs | G1 mode | Minimum driver / VBIOS |
| --- | --- | --- | --- |
| `GH100 A01 GSP BROM` | 1 | SPT | `595.71.05` / `96.00.D0.00.03` |
| `GB100 A01 GSP BROM` | 1–8 | SPT for one; MPT for several | `595.71.05` / `97.00.D9.00.35` |
| `GB110 A01 GSP BROM` | 1–8 | SPT for one; MPT for several | `595.71.05` / `97.10.64.00.0C` |

The [local verifier](../../tools/nvidia-verifier/README.md) authenticates legacy opaque-data v1 and NVDAOD v2. For v2, require claims 4.0 with no opaque RIM mismatches and read the signed raw device mode (ID 36, type `0x85`) on every GPU. [Field interpretation and validation](../evidence/client/2026-12-19-nvdaod.md).

[GPU_POLICIES / checkGpuAppraisal() / rateGpuAppraisal()](../../packages/core/src/gpu-appraisal.ts) apply the same rules to local and NRAS verdicts. Authenticated unrevoked below-floor firmware, nonce-only association and Hopper PPCIe with unattested NVSwitches are G2 gaps; incomplete serving coverage is G3. NEAR/Chutes/Privatemode cannot raise G3 using provider-assembled lists or successful individual checks.

Floors are the oldest signed, unrevoked versions seen at qualification, not a total security ranking or a promise that all newer versions are safe. Reference matching and revocation still apply. Worker-selected still-valid collateral can lag a new revocation until expiry; the [Tinfoil contract](../contracts/tinfoil-public-builds.md#client-session-and-limits) records the observed validity limits.
