# NEAR SEV-SNP attestation, 2026-12-18

On 2026-12-18 every NEAR route rejected DeepSeek V4.1 Flash 1214 with `TEE_CPU_POLICY_REJECTED`. Its reports carried an empty `intel_quote`, null `tcb_info.mrtd`/`rtmr*`, an empty event log and a new hex field, `dstack_attestation`. This record identifies that format, the checks pi-tee now applies to it, and the results.

Observed 2026-12-18 07:59–11:04 UTC on Linux x64 with Node 24.22.1, `@nearai/inference-sdk` 0.1.0, `@phala/dcap-qvl` 0.6.3, Go 1.26.6 and [go-sev-guest bec7bdb637fd](https://github.com/tinfoilsh/go-sev-guest/tree/bec7bdb637fd). Client: the branch adding this record, on main [6e39532](https://github.com/ariofrio/pi-tee/commit/6e39532). Contacted: NEAR's endpoints and gateway, AMD's KDS, Intel's PCS and NVIDIA's collateral services (GPU diagnostics). NRAS was not contacted, and NEAR was not contacted outside its APIs.

## The format

| Source (pinned) | What it establishes |
| --- | --- |
| [nearai/inference-proxy 5576ad5](https://github.com/nearai/inference-proxy/commit/5576ad51ae1b46563515d15cb7782cf0f4138324) (#389), [`info_is_tdx`/`collect_cvm_evidence`](https://github.com/nearai/inference-proxy/blob/0143b9ed93f6848b21b897d14bd94d8505758e15/src/attestation.rs#L1495-L1530) | When dstack's `Info` has no MRTD, the proxy calls dstack `Attest` and sends its hex output as `dstack_attestation`, with `intel_quote: ""` and `event_log: []`. TDX guests keep the old format. `build_report_data` is unchanged: `SHA-256(signing key ‖ TLS SPKI) ‖ nonce`. |
| [Dstack-TEE/dstack 5f9c377 `attestation.rs`](https://github.com/Dstack-TEE/dstack/blob/5f9c377afd35f864189e398a5a62d56562d11d68/dstack/dstack-attest/src/attestation.rs#L841-L937) | A leading `0x00` is SCALE `LegacyVersionedAttestation::V0`; a MessagePack map prefix is V1. `Attestation { quote, runtime_events, report_data, config }` ([L1637](https://github.com/Dstack-TEE/dstack/blob/5f9c377afd35f864189e398a5a62d56562d11d68/dstack/dstack-attest/src/attestation.rs#L1637)); `AttestationQuote` tag 0 is TDX, 3 is `DstackAmdSevSnp(SnpQuote { report, cert_chain, mr_config })` ([L1535](https://github.com/Dstack-TEE/dstack/blob/5f9c377afd35f864189e398a5a62d56562d11d68/dstack/dstack-attest/src/attestation.rs#L1535), [L824](https://github.com/Dstack-TEE/dstack/blob/5f9c377afd35f864189e398a5a62d56562d11d68/dstack/dstack-attest/src/attestation.rs#L824)). |
| [dstack `mr_config.rs`](https://github.com/Dstack-TEE/dstack/blob/5f9c377afd35f864189e398a5a62d56562d11d68/dstack/dstack-types/src/mr_config.rs#L109-L205) | SEV-SNP `HOST_DATA` = `SHA-256("dstack-mr-config-v3:" ‖ 0x00 ‖ mr_config document)`. `MrConfigV3` carries `compose_hash`, optional `app_id`, `instance_id`, `key_provider_id`, `gpu_policy_hash`, `app_epoch`. |
| `@nearai/inference-sdk` 0.1.0 (pinned) to 0.4.0 | No `dstack_attestation` support. 0.1.0's schema drops the field and calls the TDX verifier with `""`. |
| `@nearai/inference-sdk` 0.5.0 (2026-12-17, [9199822](https://github.com/nearai/inference-sdk/commit/91998228f84d83f59cb510b1852135cb23b9ec76)) | Verifies it with a bundled Rust WebAssembly verifier; see the differential below. |

Decoded fresh 1214 evidence (4384 bytes, nonce `fa264ba8…e1b9`, 08:00 UTC):

| Bytes / field | Content | Authenticated by |
| --- | --- | --- |
| `00` `03` | V0, `DstackAmdSevSnp` | Structure only |
| `81 12` + 1184 bytes | SNP report v5: VMPL 0, policy `0x30000`, CPUID `1a/02/01` (Turin C1), firmware 1.58 build 10, current = reported = committed = launch TCB FMC `01` BL `03` TEE `03` SNP `08` µcode `76`, platform info `0x65` | AMD (VCEK → SEV-Turin → ARK-Turin, CRL) |
| `cert_chain` | Empty, so VCEK and CRL come from KDS | — |
| `mr_config` | `{"app_epoch":0,"app_id":"284c9a1e…","compose_hash":"d82a5c1c…","gpu_policy_hash":"44136fa3…","instance_id":"de7ffef4…","key_provider":"kms","version":3}` | The report's `HOST_DATA` (`e8190600…`) |
| `runtime_events` | Empty: no RTMR exists to bind them | — |
| `report_data` | Equal to the report's `REPORT_DATA`: `SHA-256(signing key ‖ SPKI)` ‖ the client's nonce | The report |
| `config` | dstack VM config JSON, including OVMF/kernel/initrd hashes and the kernel command line | Not authenticated; unused |
| JSON `info.tcb_info` | `app_compose` (its SHA-256 equals `compose_hash`); `mr_aggregated`, `os_image_hash`, `vm_config` | Only `app_compose`, through `compose_hash` |

With openssl, the report's ECDSA P-384 signature verified under the VCEK KDS served for chip `c16bb3d9c6ce7192` at that TCB, and the VCEK chained to SEV-Turin and ARK-Turin (DER SHA-256 `1f084161…dd3f6a`). The ARK-signed CRL (updated 2026-11-24, next 2027-01-09) revoked neither, and a one-bit change failed verification.

New in these reports: no `compose_manager_attestation`, `gpu_policy_hash` in the launch config, NVIDIA Blackwell (GB100) GPU evidence, and `key_provider_info.id` empty. On 1017, the TDX `key-provider` event binds the KMS root key; the SEV-SNP launch configurations sampled here name no `key_provider_id`, so the KMS identity is not bound.

## What pi-tee checks

| Requirement | Intel TDX (unchanged) | AMD SEV-SNP (new) |
| --- | --- | --- |
| Hardware authentication | dcap-qvl quote against Intel PCS collateral | [Packaged Go verifier](../../../tools/snp-report-verifier/README.md): pinned ARK-Turin, KDS VCEK and CRL, CRL window, VCEK HWID equal to a nonzero eight-byte CHIP_ID |
| Status and floors | Intel status, TDX SVN and collateral editions | Shared SNP floors for H1; hard minimum (AMD-SB-3019/3020/3027) or rejection below; no manufacturer status exists |
| Production guest | Debug off | VMPL 0, debug off, no migration agent, non-provisional firmware |
| Nonce, signing key, TLS SPKI | SDK, from the quote's `REPORT_DATA` | SDK, from the report's authenticated `REPORT_DATA`, which must equal the envelope's |
| Deployment binding | RTMR3 replay and `mr_config_id` → `app_compose` | `HOST_DATA` → `mr_config` → `compose_hash` → `app_compose` |
| Key provider | RTMR3 binds the KMS identity, not pinned | `mr_config` binds the provider (one of dstack's six kinds) and any ID; status reports them as they are, and calls only `kms` a KMS |
| Ambiguous input | Gateway reports carrying `dstack_attestation` at all, since the gateway is appraised only as TDX; reports that are not strict UTF-8 JSON, which the SDK would decode leniently | `dstack_attestation` beside an Intel quote, TDX event log or TDX measurements; dstack TDX quotes; V1 envelopes; certificate chains; runtime events; non-canonical SCALE or `mr_config`, including a leading byte-order mark, which is kept in the hashed bytes |

The adapter hands the SDK a handle in place of the Intel quote and one compose-hash event whose replay the authenticated launch configuration must reproduce ([dstack.ts](../../../packages/nearai/src/dstack.ts)). The SDK then applies its usual binding, signing-key, OHTTP and response checks. TDX reports reach the SDK unchanged.

## Endpoint survey

Fresh nonces, 08:00:34–08:00:42 UTC, unauthenticated report requests to all 17 registry endpoints:

- **SEV-SNP (`dstack_attestation`).** `deepseek-v4-1-flash-1214` and `-1214-abliterated`.
- **TDX (`intel_quote`).** DeepSeek 1017 and its abliterated variant, `glm-5-3-flash`, `privacy-filter`, `qwen3-6-35b`, `qwen3-8-27b` and its abliterated variant, `qwen3-embedding`, `qwen3-reranker`, `qwen3-vl-30b`, `whisper-large-v3`.
- **Connection reset.** `flux2-klein`, `glm-5-3-flash-long`, `kimi-k3-1-pro` and its abliterated variant.

Every answering endpoint echoed the nonce and reported the TLS SPKI seen on its socket. At 09:12 UTC the 1214 instance had changed (`instance_id` `1c610454…`, chip `1249069ca70f0fad`), and both 1214 endpoints served the same CVM, launch configuration and TLS key with different signing keys.

## Results

Client: the two code commits on this branch, as first pushed (09:30–09:34) and after review fixes (10:19–10:23 and 11:01–11:04). Times UTC.

| Check | Result |
| --- | --- |
| Main before this change: 1214 direct at 46f862f (08:01), gateway at 6e39532 (09:12) | Both rejected: `quote.verification_failed`, cause `TEE_CPU_POLICY_REJECTED` |
| Direct 1214 / 1214-abliterated / 1017, 09:30–09:31 and 10:19–10:20; 1214 and 1017 at 11:01 | A3 H1 G3 X3 each; SEV-SNP for 1214, Intel `UpToDate` for 1017 |
| Gateway 1214 / 1214-abliterated / 1017, 09:31 and 10:20; 1214 and 1017 at 11:01 | A3 H1 G3 X3 each; TDX gateway, SEV-SNP or TDX model |
| `smoke:pi nearai deepseek-ai/DeepSeek-V4.1-Flash-1214 --direct`, `host=current`, Node, 09:31–09:33, 10:20–10:21 and 11:01–11:02 | All passed: login/catalog, completion/usage, Unicode tool call, reasoning, RPC cancellation |
| The same for 1017, 09:33–09:34, 10:22–10:23 and 11:03–11:04 | All passed. Runs at 10:21 and 11:02 stopped at the reasoning step after passing the tool call; the 11:02 run reported "No reasoning content was observed". The immediate reruns passed every step |
| `smoke:near-gpu deepseek-ai/DeepSeek-V4.1-Flash-1214`, 09:34 | CPU H1, GPU evidence verified locally; the main thread's fetches reached only NEAR's catalog and registry and `kdsintf.amd.com` |

The first run of the direct check on the abliterated endpoint at 09:26 failed: KDS answers repeated VCEK requests within seconds with HTTP 429 and `Retry-After: 10`. Collateral downloads now wait once when KDS asks for at most 15 seconds in decimal digits; a 429 without `Retry-After` fails. The runs above include that wait.

## Differential against NEAR SDK 0.5.0

Both verifiers ran offline over the 09:12 captures of both 1214 endpoints, unmodified and with 16 variations each, with KDS collateral fetched once. NEAR's side ran the SDK's bundled WebAssembly (`prepare`, `verify_snp_report`, `verify_deployment`). pi-tee's side ran this branch's admission and packaged verifier.

| Variation | NEAR 0.5.0 | pi-tee |
| --- | --- | --- |
| Unmodified | Accept | Accept, H1; identical `REPORT_DATA`, `HOST_DATA`, measurement and compose hash |
| Signed measurement, `REPORT_DATA`, reported TCB or policy (debug) changed; signature changed | Reject | Reject |
| Byte set in the unsigned report trailer | Reject (reserved bytes) | Reject (go-sev-guest MBZ check) |
| Envelope `report_data` differs from the report | Reject | Reject |
| `app_compose` or `mr_config` changed | Reject | Reject |
| **Runtime events present** | **Accept** (ignored on SEV-SNP) | **Reject** |
| Garbage certificate chain, trailing byte, TDX tag over SNP bytes, non-canonical compact length | Reject | Reject |
| VCEK for another TCB, Genoa CRL | Reject | Reject |
| Time after the CRL's `nextUpdate` | Reject | Not run through WebAssembly, which uses the host clock; Go unit tests cover the window |

Policy differences read from [NEAR's source](https://github.com/nearai/inference-sdk/blob/ff78088cc470810ee859fcb41f35b2487e56c453/rs/src/snp/report.rs#L10-L169), which signed evidence cannot exercise:

- **Minimum TCB.** NEAR's baseline is stricter: it rejects reported, committed or launch TCB below FMC `01`, bootloader `03`, TEE `03`, SNP `08`, µcode `76`. pi-tee keeps its bulletin-derived floors: H1 needs FMC `01`, bootloader `01`, TEE `01`, SNP `08`, µcode `76` on current and launch TCB, and H2 runs down to the hard minimum of SNP `04`, µcode `51`. The reported TCB, which selects the VCEK and may be lower than current, is held only to the hard minimum. No AMD bulletin establishes bootloader or TEE `03`; [AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html) and [AMD-SB-3061](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3061.html) set SNP `08` and microcode `76`.
- **Firmware version and provisional firmware.** NEAR checks neither firmware build/ABI nor that committed equals current firmware. pi-tee requires ABI 1.58, build 10 for H1, and non-provisional firmware.
- **Status.** NEAR's JavaScript reports every SEV-SNP report as `UpToDate` ([model-hardware.ts L235](https://github.com/nearai/inference-sdk/blob/ff78088cc470810ee859fcb41f35b2487e56c453/js/src/core/model-hardware.ts#L235)). pi-tee rates H1 or H2 from its floors.
- **Other checks.** NEAR requires report version 5, `key_provider: "kms"`, consistency between platform info and guest policy, and a non-zero measurement; pi-tee checks none of these. pi-tee requires canonical `mr_config` encoding, empty runtime events and the CRL validity window in its own code.

## Verifier build

`npm run build:wasm -- --go-only` produced an uncompressed `snp-report-verifier.wasm` with SHA-256 `b5b1904d14b0735c0256bbe97dbbec75ffffa2627eeb36ce409be82160b87644` in two separate build directories (committed gzip `e8419fa8…f4bc1c`). The same builds reproduced the Tinfoil helper's pin `c43ee86d…856d`. The CI WebAssembly rebuild is recorded with the branch's workflow runs.

## Not established

- **KMS.** Which KMS issued the 1214 CVM's keys; its launch configuration does not say.
- **Launch measurement.** The authenticated SEV-SNP measurement is not compared with a reference image, as TDX MRTD/RTMR0–2 are not.
- **Other CPUs.** Genoa and other Turin steppings are rejected, not qualified.
- **GPU coverage.** Unchanged: G3.

Raw captures are kept privately in this investigation's thread storage: the two 09:12 reports (SHA-256 `1b1ee4d8…6f6726` and `da805808…34a682`), the 01:50 sample (`32050dfb…abec244`) and the differential results (`059be774…dcaa4`). No credential, prompt or response is recorded here.
