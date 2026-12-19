# Provider guide

These are installed adapter capabilities, checked against the merged implementation. Levels apply only after the current request's checks pass. Instances can differ; [dated results](evidence/README.md) do not promise fleet availability. Definitions are in the [security model](security-model.md), with complete [policy syntax](reference/policy.md).

| Provider / route | Verified levels | Tightest policy for the stated case |
| --- | --- | --- |
| [Tinfoil direct / billing gateway](providers/tinfoil.md), current protected worker | A1 H1 G1 X2 B3 S3 I3 | `public-builds,egress=metadata` |
| Classic Tinfoil SEV-SNP worker below local floors, otherwise G1 | A1 H2 G1 X2 B3 S3 I3 | `public-builds-trust-host,egress=metadata,host=outdated-firmware,gpu=verified` |
| Tinfoil router | A3 H3 G3 X3 I3 | `trust-provider-and-host` |
| [NEAR Gateway / deprecated Direct](providers/nearai.md), current CPU evidence | A3 H1 G3 X3 I3 | `trust-provider-and-host,host=current` |
| NEAR fresh outdated/below-floor CPU evidence | A3 H2 G3 X3 I3 | `trust-provider-and-host,host=outdated-firmware` |
| [Chutes instance-key route](providers/chutes.md), current CPU evidence | A3 H1 G3 X3 I3 | `trust-provider-and-host,host=current` |
| Chutes fresh outdated/below-floor CPU evidence | A3 H2 G3 X3 I3 | `trust-provider-and-host,host=outdated-firmware` |
| [Privatemode mesh](providers/privatemode.md) | A2 H3 G3 X3 I3 | `trust-provider-and-host,code=fixed-private` |

No route currently establishes X1. Every route is I3, which is [report-only](security-model.md#isolation); classic Tinfoil public workers also report each isolation criterion ([details](providers/tinfoil.md#isolation)). [Tinfoil v3](providers/tinfoil.md#public-workers) requires the qualified gateway runtime and fresh local H1/G1. Classic Tinfoil's authenticated G2 gaps require a policy admitting those actual levels; the table's G1 examples do not imply all workers qualify. Intel `OutOfDate` Tinfoil public workers are unavailable under every policy because the pinned verifier rejects them.

All four providers support native key login, tool chat, reasoning, usage and cancellation. Privatemode starts with a three-model snapshot until Pi restores or fetches its credentialed catalog. All four discover supported chat/tool models. Prices and capabilities are provider claims. Missing prices are labeled, and NEAR pricing tiers beyond base costs are not modeled.

Pi's thinking level is sent as each host accepts it, inside the encrypted request. Qwen3.8, Qwen4 35B A3B, GLM-5.2, GLM-5.3, Kimi-K3, Kimi-K3.1-Pro and Inkling 2 Small and Mini receive their chat template's own effort: each level selects the template's effort of the same name, else the next stronger one, and xhigh/max are offered only where the template names them; Pi's full API never sends one a template rejects. In the NEAR and Chutes template mappings, GLM-5.3 and Kimi-K3.1-Pro always think, and Inkling 2 Small and Mini have no off switch, so off selects their lowest effort. Inkling's own `none` effort is not used, because the model then writes its reasoning into the answer. Chutes' DeepSeek-V4-Flash-0731 takes a top-level effort, which also turns its thinking on: off sends `none`, low/medium `high` and high `max`. This assumes SGLang's "preview" DeepSeek-V4 profile, where `max` adds DeepSeek's own high-effort prompt; under the "official" profile, `max` selects the model's real maximum. Which profile Chutes runs is unverified. Other Tinfoil models use the efforts its catalog names. Other NEAR and Chutes reasoning models only switch thinking on or off, because their templates refuse or ignore effort names they do not define. Tinfoil's `gpt-oss-120b` cannot turn reasoning off. Privatemode sends top-level effort for known templates ([details](providers/privatemode.md#models-and-reasoning)). [Catalog mapping](../packages/core/src/catalog.ts).

The [ecosystem survey](provider-survey.md) covers prospective providers separately. It is not an installed-adapter support matrix.
