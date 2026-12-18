# NEAR Direct sunset, 2026-12-18

[NEAR's migration guide](https://docs.near.ai/cloud/guides/direct-to-gateway.md) says Direct support ends on December 18, 2026, and calls for Gateway's `InferenceClient`, the Gateway catalog ID and the same API key. That is a support deadline, not evidence of an outage.

## Why still compare routes

At 20:25 UTC, the [discovery adapter](../../../packages/nearai/src/discovery.ts) at [ad1e51a](https://github.com/ariofrio/pi-tee/commit/ad1e51a27e982c9e8626d914f7aca7aa584c469b) found 17 entries in the [registry](https://completions.near.ai/endpoints). Eight declared tool models had matching Direct hosts: DeepSeek V4.1 Flash 1017 and 1214 and their abliterated variants, Qwen3.6 35B, Qwen3.8 27B and its abliterated variant, and GLM-5.3 Flash. All eight were also Gateway candidates. The other four attestation-declared tool models had neither supported Gateway metadata nor a Direct match. These are public catalog claims, not host probes or admission. [Earlier same-day checks](2026-12-18-sev-snp-attestation.md#results) authenticated both routes for 1017 and 1214.

Previously [NEAR registered Direct first](https://github.com/ariofrio/pi-tee/blob/ad1e51a27e982c9e8626d914f7aca7aa584c469b/packages/nearai/src/index.ts#L85-L151). [Core](https://github.com/ariofrio/pi-tee/blob/ad1e51a27e982c9e8626d914f7aca7aa584c469b/packages/core/src/provider.ts#L264-L319) appraised both available routes in sequence and picked the strongest admitted session, Direct on a tie. Failed discovery left no Direct candidates and a note in status; rejected hosts had per-request skip reasons. Gateway could already win on its own evidence, but Direct could consume the deadline first, or win and then fail at dispatch. No replay is safe after a possible send.

Catalog overlap does not imply equivalent evidence. The [Gateway-only candidate](https://github.com/ariofrio/pi-tee/commit/4c84d09751056eeae76dca844dcc8a0b4cd7937a) selected H2 in a synthetic case where Direct could establish H1 and the policy admitted both. Removing Direct also costs the credential-free [evidence smoke](../../../scripts/live-near-gpu.ts) and the option to withhold credentials until socket approval.

[Concurrent comparison](../../../packages/nearai/src/index.ts) keeps timely Direct H1 ahead of Gateway H2, preferring Gateway on ties. The two-second supplemental discovery cap leaves the shared catalog usable if the registry stalls. When both routes compete, each has up to 30 seconds or half the remaining request timeout, whichever is shorter. All Direct hosts share its budget. This reserves time for dispatch but cannot guarantee availability. A slower H1 on either route can be missed, and both paths can spend resources on collateral and GPU diagnostics. Neither thresholds nor verifiers change. [Credential boundary and diagnosis](../../providers/nearai.md).

## Validation

### Bounded comparison and KDS cache

At [089ac23](https://github.com/ariofrio/pi-tee/commit/089ac238e1293d46ec657d07af6cc625b24cac45), the [native dispatch regression](../../../tests/near-direct-discovery.test.ts) stalls Gateway evidence under a four-second timeout. Before the fix the request aborted without dispatch; now Gateway closes and Direct H1 sends once. [Synthetic KDS tests](../../../tests/snp-report.test.ts) hold the CRL or first verification open until the second appraisal joins. Instead of two downloads of each input, one VCEK and one CRL serve both reports; one verification fails and the other succeeds. Separate tests cover non-overlapping reports, chip and TCB separation, persistence after commit, refresh, signed expiry and rollback.

**Prompt-free 1214 checks.** Linux x64, Node 24.22.1, [lockfile](../../../package-lock.json) SHA-256 `6f09bd59f22d45fab7ad465d6344851493997905fa0af024c4a665df73f055dd`. The harness opened and disposed both native transports concurrently with a 30-second limit, without inference or NRAS. At 21:54:45 UTC, starting with an empty cache, three distinct VCEK URLs and one Turin CRL returned HTTP 200. Direct qualified H1 in 5.94 seconds, Gateway H1 in 10.91 seconds. At 21:54:58 a separate process using that cache made no KDS requests; both qualified H1 again (7.60 and 13.20 seconds respectively). This does not establish sustained availability.

A preliminary 20-second limit at 21:53:17 let Direct qualify H1 but cut off Gateway: a VCEK request received HTTP 429 with `Retry-After: 10` about 15 seconds into appraisal. The 30-second cap allows room for such a retry on long requests; a late 429 or short caller deadline can still preclude it. [Cache scope and revocation lag](../../reference/hardware-policy.md#amd-sev-snp).

### Earlier dispatch and Pi tests

These tests predate the two-sided comparison limit and the Intel and AMD disk caches. The concurrent client capped only Direct at ten seconds or half the remaining timeout. They do not qualify the new cache paths for inference.

Concurrent client [cd7d3cc](https://github.com/ariofrio/pi-tee/commit/cd7d3cc305bee673b3a31285b852c483cee8cc5b); earlier Gateway-only client [aa9b1f0](https://github.com/ariofrio/pi-tee/commit/aa9b1f0b4bd519b9356e93b86af834d704925f14). Both: Linux x64, Node 24.22.1, Pi 1.0.4, `@nearai/inference-sdk` 0.1.0, `@phala/dcap-qvl` 0.6.3; [lockfile](../../../package-lock.json) SHA-256 `c53eb892eb611f5d80a958a51a4de421b14a0335599f84e3144ec2184d2bf215`.

[Synthetic native dispatch tests](../../../tests/near-direct-discovery.test.ts) on Node and Bun verify concurrent appraisal, the H1-over-H2 case, Gateway winning a tie even when Direct finishes first, disposal of both sessions on cancellation, and no replay after dispatch. With a 1.5-second request timeout, a stalled Direct host exhausts the shared budget and closes before Gateway sends; a second host gets no fresh budget. With a 410 or empty registry or an unreachable host, at `host=current` a simulated H1 Gateway receives one request even on HTTP 503; H2 receives none. A Gateway pin skips Direct entirely. These tests exercise selection and reporting, not hardware authentication. The offline suites skipped private-fixture cases and the unrelated live Privatemode test; no NEAR test was skipped.

### Live Pi procedure

[Full Pi suite](../../../scripts/live-pi.ts), `nearai <model> --gateway`, `PI_TEE_POLICY=trust-provider-and-host,host=current`, with an isolated key store and capped synthetic prompts. The harness checks the picked route and levels on every assistant message. At aa9b1f0 and cd7d3cc it registered the compiled default provider; [416dc33](https://github.com/ariofrio/pi-tee/commit/416dc33f2166e453a6342946063eb2d43a00ede4) pins Gateway **before** dispatch for this flag, without changing the adapter. Times below are UTC on 2026-12-18. The runs are potentially billable. No NRAS calls or compiled Bun Pi runs.

### Concurrent selection (cd7d3cc)

| Model | Automatic selection | Full Gateway suite |
| --- | --- | --- |
| `deepseek-ai/DeepSeek-V4.1-Flash-1017` | 21:24:07–21:26:36, no reasoning after successful tool follow-up | 21:26:46–21:29:39, passed on rerun |
| `deepseek-ai/DeepSeek-V4.1-Flash-1214` | Gateway not consistently selected; see below | 21:36:50–21:38:41, passed **pinned** at 416dc33 |
| `z-ai/glm-5.3-flash` | Gateway selected throughout | 21:29:12–21:31:18, passed |

Each passing suite had five **near-gateway A3 H1 G3 X3** dispatches with the same authenticated CPU observations as below. Each passed login/catalog, completion/usage, stored-key precedence, Unicode tool execution/follow-up, reasoning/final text and local RPC cancellation. This qualifies the sampled Gateway requests, not uninterrupted availability of either route.

**1214 failures.** At 21:26:36 the Gateway assertion failed at reasoning after a successful Gateway tool follow-up; the 21:29:24 run lacked a picked-route report at the tool step. With additional local route-status instrumentation at 21:31:38, Gateway H1 won the first request when Direct exhausted its budget; the next request rejected both routes (`TEE_POLICY_ROUTE_REJECTED`, Direct timed out and Gateway reported `TEE_ATTESTATION_REJECTED`). At 21:34:18 the CLI exited unsuccessfully without a route report; the cause was not captured. At 21:34:57 Gateway failed appraisal and Direct H1 won, failing the Gateway-only assertion. This last result is why explicit Gateway qualification now pins the route instead of merely checking it afterward.

**Collateral availability.** Separate prompt-free 1214 appraisals at 21:32:57 reproduced a Direct timeout and Gateway rejection: AMD KDS returned HTTP 429 with `Retry-After: 10` on a VCEK request and again on the permitted retry. Both routes qualified H1 in the next two checks in that process. In a cold process at 21:35:38 both qualified H1 after one VCEK retry; a separate Gateway-only check at 21:36:10 qualified H1 without a retry. This demonstrates a failure mode, not the cause of every failed Pi run. No collateral or admission requirement was relaxed.

### Earlier Gateway-only Pi runs (aa9b1f0)

| Model | First run | Separate rerun | Authenticated CPU observations |
| --- | --- | --- | --- |
| `deepseek-ai/DeepSeek-V4.1-Flash-1017` | 20:55:09–20:57:51, no reasoning | 21:00:23–21:03:12, passed | Intel UpToDate |
| `deepseek-ai/DeepSeek-V4.1-Flash-1214` | 20:57:51–21:00:05, no reasoning | 21:03:12–21:05:29, passed | Intel UpToDate; SEV-SNP Turin C1, firmware 1.58 build 10, current and launch TCB FMC 01, BL 03, TEE 03, SNP 08, microcode 76 |
| `z-ai/glm-5.3-flash` | 21:00:05–21:02:24, passed | — | Intel UpToDate |

All 23 potentially billable dispatches reported **near-gateway A3 H1 G3 X3** (14 Intel-only observations, nine with SEV-SNP model evidence). The two first DeepSeek runs passed login/catalog, completion/usage, stored-key precedence and Unicode tool execution/follow-up, then stopped at “No reasoning content was observed” before cancellation. The unchanged reruns and GLM passed those checks, reasoning/final text and RPC cancellation at the response-consumption barrier. That checks local cancellation, not remote generation stop. The reruns were new suites, not provider retries.

These earlier runs sent no Direct inference. The results extend the [earlier Gateway socket evidence](gateway-socket.md) for the sampled requests only. They do not establish exclusive key custody, GPU coverage or continued availability. The table records sanitized outcomes; no raw reports, credentials or transcripts are included.
