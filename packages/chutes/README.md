# pi-chutes

Chutes extension for Pi 1.0.4 with native API-key login, model discovery, streamed chat, tools, reasoning, usage and cancellation. Packages are unpublished; use the locked Node 24 [checkout/quick start](https://github.com/ariofrio/pi-tee/blob/main/docs/quick-start.md). Each extension loads its own provider dependencies and shared `pi-tee-core`.

From the checkout:

```sh
npm ci --ignore-scripts
npm run check
PI_TEE_POLICY=trust-provider-and-host,host=current \
  node_modules/.bin/pi -e packages/chutes/dist/extension.js
```

Use `/login chutes`; Pi's stored key wins over `CHUTES_API_KEY`. `/logout` removes it. `/chutes status`, `/chutes models refresh` and `/chutes policy <setting>` use the [shared command contract](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/commands-settings.md). Policy changes abort active requests and are session-only.

A3/G3/X3 with fresh H1/H2. The [evidence report](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/ratings.md#optional-evidence-schema-version-2) distinguishes a CPU-bound workload and GPU list from independent GPU authentication and coverage. Complete chat bodies are sealed to a freshly verified instance ML-KEM key; ordinary WebPKI API sees credentials/routing. Read the [provider guide](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/chutes.md) for admitting policies, exact credentials/plaintext recipients and diagnosis; [policy](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/policy.md) defines syntax/migration. Catalogs and earlier runs never authorize a new request. Pi's thinking level reaches known chat templates as their own effort names ([thinking levels](https://github.com/ariofrio/pi-tee/blob/main/docs/providers.md)).

TDX quotes with an embedded PCK chain use the [shared Intel collateral cache](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/hardware-policy.md#intel-tdx). Without POSIX ownership checks or built-in SQLite, the client fetches fresh inputs instead of using [private local storage](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/commands-settings.md). The verifier rechecks them for each quote.

These protections cover this provider's dispatches. Local code and other Pi providers/tools can transmit conversation plaintext. [Security boundary](https://github.com/ariofrio/pi-tee/blob/main/SECURITY.md), [runtime/response limits](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/support-limits.md), [qualification evidence](https://github.com/ariofrio/pi-tee/blob/main/docs/evidence/README.md).

Run `npm run check:chutes-peer` from the checkout to check request and stream interoperability against the [hash-pinned browser client](https://github.com/ariofrio/pi-tee/blob/main/docs/procedures/README.md). This does not contact a serving instance.

Library API: `createChutesProvider()` from `pi-chutes`; `dist/extension.js` is the Pi entry point. Fresh tarballs may resolve different SDK dependencies and require separate qualification.

Written by Codex.

## Earlier section links

<a id="admission"></a>

See [Admission](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/chutes.md).

<a id="content-and-metadata"></a>

See [Content and metadata](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/chutes.md).

<a id="validation"></a>

See [Validation](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/chutes.md).
