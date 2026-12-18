module github.com/ariofrio/pi-tee/tools/snp-report-verifier

go 1.26.6

require github.com/tinfoilsh/go-sev-guest v0.0.0-20260818055935-bec7bdb637fd

// Shared dependencies stay at the versions tools/tinfoil-public-build resolves.
require (
	github.com/google/logger v1.1.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)
