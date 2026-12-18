# Chutes thinking efforts for Inkling 2 Mini and Qwen4 35B A3B, 2026-12-18

Observed 2026-12-18 08:00–08:30 UTC from Daneel (Linux x64), Node 24.22.1, client [46f862f](https://github.com/ariofrio/pi-tee/commit/46f862f) plus this change, locked Pi 1.0.4, policy `trust-provider-and-host`. Adapter behavior only; admission and ratings are unchanged.

## Template pins

Chutes reports each chute's Hugging Face revision as `revision` on `api.chutes.ai/chutes/{chute_id}`.

| Chute | Served revision | Effort control |
| --- | --- | --- |
| `thinkingmachines/Inkling-2-Mini-TEE` | [`fcd43a4`](https://huggingface.co/thinkingmachines/Inkling-2-Mini/blob/fcd43a4241eb71e9f56f5f4d4bb125438cc613d9/chat_template.jinja) | `reasoning_effort` with Inkling 2 Small's effort map (`none` 0.0 … `xhigh`/`max` 0.99, default 0.9); no switch. The template differs from Small's [`aac9741`](https://huggingface.co/thinkingmachines/Inkling-2-Small/blob/aac974122acd33ddb0d3e1f54433a9c5dd2249ce/chat_template.jinja) only in generation markers. |
| `Qwen/Qwen4-35B-A3B-TEE` (root `RadixArk/Qwen4-35B-A3B-NVFP4`) | [`7d83fac`](https://huggingface.co/RadixArk/Qwen4-35B-A3B-NVFP4/blob/7d83fac3c8f038eebf69d6373e332853fb5001a7/tokenizer-compat/chat_template.jinja#L94-L113) | `reasoning_effort` in `low`, `high`, `xhigh`, `off` (default `high`); `enable_thinking=false` selects `off` and conflicts with any other effort. [`encoding_qwen4.py`](https://huggingface.co/RadixArk/Qwen4-35B-A3B-NVFP4/blob/7d83fac3c8f038eebf69d6373e332853fb5001a7/encoding_qwen4.py#L123-L149) has the same mapping. |

## Live observations

Twenty credentialed Pi requests through the native Chutes route, each admitted A3/H1/G3/X3, cover eight model-level combinations. Each combination below succeeded at least once. The rest were retries after an intermittent `TEE_RESPONSE_REJECTED` (Chutes now ends streams with only the encrypted `[DONE]`, handled separately) and prompts whose answers didn't quote the effort line. The model was asked to quote any effort line in its instructions. Qwen4 answered NONE at low and off, and once paraphrased its low line as "medium", so those rows record reasoning length from one request each instead. Transcripts and raw responses were not retained.

| Model | Pi level | Sealed effort | Observed |
| --- | --- | --- | --- |
| Inkling 2 Mini | off / low / medium / high | `minimal` / `low` / `medium` / `high` | Quoted "Thinking effort level: 0.1" / "0.2" / "0.7" / "0.9" |
| Qwen4 35B A3B | high / xhigh | `high` / `xhigh` | Quoted "Reasoning effort is set to high." / "… xhigh." |
| Qwen4 35B A3B | off / low | switch off / `low` | `17 × 19`: no reasoning, 4 output tokens / 11 characters of reasoning, 15 output tokens |

Before this change both models received only the on/off switch; Inkling 2 Mini reported effort 0.7 to a private-inference benchmark run.

## Limits

Template pins are Chutes' current revisions; a new revision needs a fresh check. Pi's full `stream()` API skips level clamping. For chat-template efforts it now sends no effort for an xhigh or max the template neither names nor accepts as an alias (Inkling accepts max), and that path was tested with synthetic requests only. Top-level efforts, such as Privatemode's, still forward an unmapped level unchanged, as before.
