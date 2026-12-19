# Build and qualify verifier artifacts

Follow [CONTRIBUTING](../../CONTRIBUTING.md). The [NVIDIA build inventory](../../tools/nvidia-verifier/README.md) owns source/toolchain locks, reviewed patches, prerequisites, license generation and reproducibility limitations. The Go helpers, for [Tinfoil classic public builds](../../tools/tinfoil-public-build/README.md), [Tinfoil v3 workers](../../tools/tinfoil-v3/README.md), [GitHub release attestations](../../tools/github-release-verifier/README.md) and [SEV-SNP reports](../../tools/snp-report-verifier/README.md), own their CLI/input contracts. Runtime sandbox mechanics belong beside their source.

1. Use locked Node 24, Go 1.26.6 (1.27.5 for the separate v3 module, selected by the build script) and Rust 1.90.0; install the source-lock recipe's prerequisites.
2. Run `npm run build:wasm`. `--go-only` rebuilds only the Go helpers, but does not replace the required full independent CI rebuild for verifier changes.
3. Check module pins, glue and third-party notices. Pins cover uncompressed bytes; gzip can vary across zlib versions. Comment changes can change Go line metadata and therefore the WASM hash even without executable logic changes.
4. Run the [WebAssembly verifier workflow](../../.github/workflows/wasm-verifiers.yml). Its fixed `/home/runner/pi-tee-wasm-build` path reproduces NVIDIA's path-dependent Rust symbols, compares pins and decompressed archives, and tests Node/Bun hosts on six desktop targets. Commit CI-built artifacts.
5. Run `npm run check:nvidia` (add `-- --collateral` for full collateral negatives), Go format/vet/tests, affected Node/Bun tests and required package smokes. Wrong-result codes and delivery failures cannot pass policy negatives.
6. Record the exact source commit, artifact digests, CI/rebuild and host results. Pushes to main additionally attest shipped files and uncompressed modules; verify a shipped artifact with `gh attestation verify <file> -R ariofrio/pi-tee`.

Build success is reproducibility evidence, not fresh serving or inference qualification. Keep outcomes in the [evidence index](../evidence/README.md).
