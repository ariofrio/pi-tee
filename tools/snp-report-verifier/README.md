# SEV-SNP report verifier

Offline Go command, packaged as a WASI module in [pi-tee-core](../../packages/core/wasm/), that authenticates one raw AMD SEV-SNP attestation report. It establishes no serving release, key custody, GPU state or inference qualification. The NEAR adapter uses it for SEV-SNP evidence that NEAR sends as `dstack_attestation`; [hardware policy](../../docs/reference/hardware-policy.md#amd-sev-snp) defines how its result is rated.

Dependencies are fixed by [go.mod](go.mod)/[go.sum](go.sum): Tinfoil's go-sev-guest fork at the revision `tools/tinfoil-public-build` uses, with shared modules at that helper's versions, and Go 1.26.6. The AMD anchor is the repo-owned [Turin ASK/ARK chain](turin_cert_chain.pem), byte-identical to AMD KDS `/vcek/v1/Turin/cert_chain` and to go-sev-guest's embedded copy (file SHA-256 `cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85`; DER SHA-256 of ARK-Turin `1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a` and SEV-Turin `5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185`). The command has no network access; the caller supplies the VCEK and CRL.

## Input and output

With `--crl`, read a single DER CRL (at most 64 KiB) from stdin. [authenticateCRL()](verify.go) checks the issuer and signature against the pinned ARK-Turin, a nonnegative CRL number and `thisUpdate ≤ now < nextUpdate`. Exit 0 and print `crl-authenticated` only on success. This authenticates a rollback-floor input, **not** a report or the ASK: a valid CRL revoking the ASK must advance the floor too.

Without arguments, read one JSON object from stdin with exactly these members; binary fields are canonical base64, `hostData` is 64 lowercase hex characters.

| Member | Content |
| --- | --- |
| `report` | The 1184-byte `ATTESTATION_REPORT` |
| `vcek` | DER VCEK from AMD KDS for the report's chip and reported TCB |
| `crl` | DER CRL from AMD KDS `/vcek/v1/Turin/crl` |
| `hostData` | The expected `HOST_DATA` |

On success it exits 0 and prints the authenticated CPUID, chip ID, `REPORT_DATA`, `HOST_DATA`, measurement, policy, platform info, firmware build and API, and current, launch, reported and committed TCB (bootloader, TEE, SNP, microcode, FMC). Otherwise it exits 1 with `{"cpuVerified":false,"failure":"TEE_CPU_POLICY_REJECTED","reason":…}`.

## Checks

[appraise()](verify.go) requires, in order:

- **Product.** Report version 3 or later from CPUID `1a/02/01` (Turin C1), the only CPU with a local floor this command admits. Genoa and other steppings are rejected.
- **Signer.** An unmasked VCEK. VLEK-signed and chip-masked reports are rejected, and CHIP_ID must be a nonzero eight-byte Turin ID followed by zero padding; go-sev-guest skips the HWID comparison for an all-zero CHIP_ID.
- **CRL window.** The CRL's `thisUpdate`–`nextUpdate` window must contain the current time; go-sev-guest checks only its signature and entries.
- **Authentication.** The VCEK chains to the pinned ASK and ARK, the ARK-signed CRL revokes neither, and the report signature verifies under the VCEK. The library refuses VCEK fetches, and the CRL fetch is answered only from the supplied CRL.
- **Hard minimum.** Reported, current and launch TCB at least FMC `01`, bootloader `01`, TEE `01`, SNP `04`, microcode `51`, and firmware API 1.58. These are the AMD-SB-3019/3020/3027 minima that preceded the current floors; below them no rating is offered.
- **Production guest.** VMPL 0, no debug, no migration agent, and firmware that is not provisional (committed TCB, build and API equal to current).
- **Binding.** The VCEK's TCB equals the reported TCB, its HWID equals the chip ID, and `HOST_DATA` equals `hostData`.

The H1 floors are applied in TypeScript to the returned values ([rateAuthenticatedSnpHost()](../../packages/core/src/snp-report.ts)).

## Test and build

```sh
GOTOOLCHAIN=go1.26.6 go -C tools/snp-report-verifier test -mod=readonly ./...
GOTOOLCHAIN=go1.26.6 go -C tools/snp-report-verifier vet -mod=readonly ./...
```

[Tests](verify_test.go) sign synthetic reports with go-sev-guest's test-only AMD chain and check that the pinned roots reject it. `npm run build:wasm` builds the module; see the [verifier build procedure](../../docs/procedures/verifier-builds.md).
