# NEAR Direct sunset, 2026-12-18

[NEAR's migration guide](https://docs.near.ai/cloud/guides/direct-to-gateway.md) says Direct support ends on December 18, 2026, and calls for Gateway's `InferenceClient`, the Gateway catalog ID and the same API key. That is a support deadline, not evidence of an outage.

## Why Gateway only by default

At 20:25 UTC, the [discovery adapter](../../../packages/nearai/src/discovery.ts) at [ad1e51a](https://github.com/ariofrio/pi-tee/commit/ad1e51a27e982c9e8626d914f7aca7aa584c469b) found 17 entries in the [registry](https://completions.near.ai/endpoints). Eight declared tool models had matching Direct hosts: DeepSeek V4.1 Flash 1017 and 1214 and their abliterated variants, Qwen3.6 35B, Qwen3.8 27B and its abliterated variant, and GLM-5.3 Flash. All eight were also Gateway candidates. The other four attestation-declared tool models had neither supported Gateway metadata nor a Direct match. These are public catalog claims, not host probes or admission. [Earlier same-day checks](2026-12-18-sev-snp-attestation.md#results) authenticated both routes for 1017 and 1214.

Previously [NEAR registered Direct first](https://github.com/ariofrio/pi-tee/blob/ad1e51a27e982c9e8626d914f7aca7aa584c469b/packages/nearai/src/index.ts#L85-L151). [Core](../../../packages/core/src/provider.ts) appraised both available routes in sequence and picked the strongest admitted session, Direct on a tie. Failed discovery left no Direct candidates and a note in status; rejected hosts had per-request skip reasons. Gateway could already win on its own evidence, but Direct could consume the deadline first, or win and then fail at dispatch. No replay is safe after a possible send.

[The new default](../../../packages/nearai/src/index.ts) removes those dependencies without changing any verifier or threshold. Removing Direct altogether would also remove the credential-free [evidence smoke](../../../scripts/live-near-gpu.ts) and the option to withhold credentials until socket approval. The library therefore retains the old comparison by explicit opt-in and keeps the Direct-only pin separate. The cost is continued maintenance of a deprecated path; reconsider removal when the endpoints disappear. [Credential boundary and diagnosis](../../providers/nearai.md).

## Validation

Client [aa9b1f0](https://github.com/ariofrio/pi-tee/commit/aa9b1f0b4bd519b9356e93b86af834d704925f14), Linux x64, Node 24.22.1, Pi 1.0.4, `@nearai/inference-sdk` 0.1.0, `@phala/dcap-qvl` 0.6.3; [lockfile](../../../package-lock.json) SHA-256 `c53eb892eb611f5d80a958a51a4de421b14a0335599f84e3144ec2184d2bf215`.

[Synthetic native dispatch tests](../../../tests/near-direct-discovery.test.ts) cover a failed Gateway with no Direct lookup by default and an HTTP 410 registry, empty registry or unreachable host with both routes enabled. At `host=current` a simulated H1 Gateway receives one request even on HTTP 503; H2 receives none. These tests exercise selection and reporting, not hardware authentication. The offline suites skipped private-fixture cases and the unrelated live Privatemode test; no NEAR test was skipped.

### Gateway Pi runs

[Full Pi suite](../../../scripts/live-pi.ts), `nearai <model> --gateway`, `PI_TEE_POLICY=trust-provider-and-host,host=current`, with an isolated key store and capped synthetic prompts. The harness registers the compiled default provider, not a forced Gateway transport, and checks the picked route and levels on every assistant message. Times below are UTC on 2026-12-18.

| Model | First run | Separate rerun | Authenticated CPU observations |
| --- | --- | --- | --- |
| `deepseek-ai/DeepSeek-V4.1-Flash-1017` | 20:55:09–20:57:51, no reasoning | 21:00:23–21:03:12, passed | Intel UpToDate |
| `deepseek-ai/DeepSeek-V4.1-Flash-1214` | 20:57:51–21:00:05, no reasoning | 21:03:12–21:05:29, passed | Intel UpToDate; SEV-SNP Turin C1, firmware 1.58 build 10, current and launch TCB FMC 01, BL 03, TEE 03, SNP 08, microcode 76 |
| `z-ai/glm-5.3-flash` | 21:00:05–21:02:24, passed | — | Intel UpToDate |

All 23 potentially billable dispatches reported **near-gateway A3 H1 G3 X3** (14 Intel-only observations, nine with SEV-SNP model evidence). The two first DeepSeek runs passed login/catalog, completion/usage, stored-key precedence and Unicode tool execution/follow-up, then stopped at “No reasoning content was observed” before cancellation. The unchanged reruns and GLM passed those checks, reasoning/final text and RPC cancellation at the response-consumption barrier. That checks local cancellation, not remote generation stop. The reruns were new suites, not provider retries.

No NRAS calls, Direct inference or compiled Bun Pi runs. These results extend the [earlier Gateway socket evidence](gateway-socket.md) for the sampled requests only. They do not establish exclusive key custody, GPU coverage or continued availability. The table records sanitized outcomes; no raw reports, credentials or transcripts are included.
