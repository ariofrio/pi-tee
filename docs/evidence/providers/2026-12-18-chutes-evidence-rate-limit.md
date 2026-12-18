# Chutes evidence rate limit, 2026-12-18

Observed 2026-12-18 07:58–08:40 UTC from Linux (Daneel, one public IP) on Node 24.22 and Bun 1.4.5, client [46f862f](https://github.com/ariofrio/pi-tee/commit/46f862f) and this branch, policy `trust-provider-and-host,host=current`. From 2026-12-17, every second Chutes request within a minute failed: the chute-wide evidence route answered HTTP 429, which pi-tee reported as `TEE_ATTESTATION_REJECTED (upstream: HTTP 429 rate-limited)`.

## Observations

Each evidence request carried a fresh random 32-byte nonce. Chutes are `Qwen/Qwen3.8-27B-TEE` (A), `google/gemma-4-26B-A4B-it-TEE` (C) and `google/gemma-4-31B-turbo-TEE` (D).

| Request | Result |
| --- | --- |
| A chute evidence, keyless, then again 8 s later | 200 in 8.0 s, then 429 with `retry-after: 52` |
| A chute evidence, keyed, then again | 200, then 429 with `retry-after: 52`, while the keyless slot was in use |
| A keyless, 60 s after the first | 200 |
| C chute evidence, keyless, while A was limited | 200 in 10.7 s |
| D keyless from Daneel; 10 s later from another IP; 11 s later from Daneel | 200; 200; 429 with `retry-after: 39` |
| Single-instance evidence, keyed: the same instance six times back to back, others between | 200 every time, 2.4–3.3 s each; [`verifyChutesInstance()`](../../../packages/chutes/src/evidence.ts) rated each H1 |
| Single-instance evidence with `schema=2` | 400 `$.query.schema: undeclared parameter` |
| `/e2e/instances/A`, keyed, 12 times in 6 s | 200 every time, with no `retry-after` |

A 429 carries `retry-after`, `content-type`, `content-length`, `server`, `via` and `date`, and the body `{"detail":"Rate limit exceeded. Try again later."}`. It carries no other rate-limit headers.

- **The limit is per chute and per caller.** Keyed requests count against the account and keyless ones against the client IP, so every keyless pi-tee process behind one address shared one slot per chute. The window starts when a request is accepted and lasts 60 seconds; a refused request does not move it.
- **Chutes documents it.** [sek8s `docs/tee-verification.md` @ 2fd9a1e](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/docs/tee-verification.md#L844-L846) was added on 2026-12-17. It allows 30 evidence requests a minute per account, or per client IP without a key, shared by the chute and single-instance routes, within a ceiling of 300 a minute across all callers. On top of that, the chute route serves each caller a given chute at most once every 60 seconds. The public chutes-api source ([3b5609f](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/rate_limit.py), 2026-09-03) predates the change.
- **Why Chutes limits it.** Each evidence request makes the instance's VM produce a fresh quote and fresh GPU evidence, and the chute route asks every instance at once. Chutes asks verifiers to check each instance once and not to poll ([Verify each instance once](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/docs/tee-verification.md#L589-L605)). No route binds fresh evidence to a request any other way: there are no batch nonces, evidence v2 is not deployed, and invocation tokens are not bound to a quote.
- **Single-instance limit not exercised.** Its 30-a-minute budget comes from the documentation; no run here reached it.

## After the change

- **What changed.** Each candidate instance gets its own fresh nonce on the keyed single-instance route. The appraisal, the levels and admission are unchanged.
- **Live runs.**
  - Node: three back-to-back `Qwen/Qwen3.8-27B-TEE` requests finished at H1 in 8.8 s, 5.6 s and 5.7 s; three `google/gemma-4-31B-turbo-TEE` requests also finished.
  - Bun: three Qwen requests finished.
  - Before the change, on Node: the first request took 10.5 s and the second failed with the 429 above.
- **Retry-After waiting.** Synthetic tests cover the wait; no live request was rate-limited on the single-instance route.
- **Intermittent response failures.** Some admitted `google/gemma-4-31B-turbo-TEE` requests failed with `TEE_RESPONSE_REJECTED`: 2 of 4 on Bun in one run, and 1 of 4 on Node in another. Each stream ended with the instance's encrypted `data: [DONE]` and no plaintext `data: [DONE]`, which pi-tee then required. A failure occurred whenever the stream closed before Pi stopped reading. This happened on every runtime and had nothing to do with evidence. Live instances seal the `[DONE]` line and its blank framing line as two separate events. The end of a stream is now the encrypted `[DONE]`.
- **After the stream-end fix.**
  - Twelve back-to-back `google/gemma-4-31B-turbo-TEE` requests (eight on Node, four on Bun) all finished at H1, along with three Qwen3.8 requests on Bun.
  - Three `thinkingmachines/Inkling-2-Mini-TEE` requests on Node ended authenticated with `length`, because the harness's 64-token cap went to reasoning.
  - On Node, the capped Pi suite on Qwen3.8 passed with policy `trust-provider-and-host,host=current`: compiled extension, login and catalog, completion with usage, stored-key precedence, a Unicode tool follow-up, reasoning, and RPC cancellation.
  - Pi now receives `[DONE]` only after a clean close. With that change, eight more gemma-4-31B-turbo requests (four on Node, four on Bun) finished at H1, and the Node Pi suite passed again.

## VM image 1.6.0 layout

[sek8s 1.6.0](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/changelogs/vm/CHANGELOG.md), released 2026-12-17, changes the quote of an instance that carries `workload`:

- **Report data.** Its first half becomes `sha256(n ‖ image digest ‖ sha256(chute_id) ‖ sha256(config_id) ‖ sha256(gpu_evidence_raw) ‖ sha256(nvswitch_evidence_raw))`, where `n = sha256(nonce + e2e_pubkey)` is the earlier value. The guest computes it in [`bind_nonce()`](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/src/sek8s/sek8s/workload/digest.py) and Chutes' reference verifier checks it in [`expected_values()`](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/tools/tee-verify/verify_chute.py#L335-L347).
- **Signed body.** The guest's attestation response becomes `{quote, gpu_evidence, nvswitch_evidence, workload}`, with the evidence as strings ([`AttestationResponse`](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/src/sek8s/sek8s/responses.py)). The chutes SDK still wraps it as `{evidence, nonce}` with the caller's nonce.

Every instance sampled on 2026-12-18 still used the earlier layout: `workload: null`, the signed `nvtrust_evidence` equal to the entry's `gpu_evidence_raw`, and `nvswitch_evidence_raw: null`. Support for the new layout is therefore checked against these sources and synthetic evidence only.

No credential, invocation token, nonce, quote, prompt or response is recorded here. Raw probe logs are kept privately.
