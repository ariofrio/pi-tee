// Command snp-report-verifier authenticates one AMD SEV-SNP attestation report
// offline. It reads the report, its VCEK and AMD's CRL from stdin and prints
// only fields it authenticated. It establishes no serving release, key
// custody, GPU state or inference qualification.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
	"unicode/utf8"
)

const maxInputBytes = 64 * 1024

// decodeInput accepts exactly one JSON object with the input's members, each once.
func decodeInput(raw []byte) (input, error) {
	var in input
	if !utf8.Valid(raw) {
		return in, errors.New("invalid UTF-8")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != 4 {
		return in, errors.New("invalid input")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return in, errors.New("invalid input")
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return in, errors.New("duplicate or invalid member")
		}
		seen[name] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return in, err
		}
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&in); err != nil {
		return in, err
	}
	if _, err := strict.Token(); err != io.EOF {
		return in, errors.New("trailing input")
	}
	return in, nil
}

func run(reader io.Reader, writer io.Writer, now time.Time) int {
	raw, err := io.ReadAll(io.LimitReader(reader, maxInputBytes+1))
	var checked *result
	if err == nil && len(raw) > maxInputBytes {
		err = errors.New("input too large")
	}
	if err == nil {
		var in input
		if in, err = decodeInput(raw); err == nil {
			checked, err = appraise(in, pinnedRoots, now)
		}
	}
	if err != nil {
		json.NewEncoder(writer).Encode(map[string]any{"cpuVerified": false, "failure": failureCode(err), "reason": err.Error()})
		return 1
	}
	if json.NewEncoder(writer).Encode(checked) != nil {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--crl" {
		der, err := io.ReadAll(io.LimitReader(os.Stdin, maxInputBytes+1))
		if err != nil || len(der) > maxInputBytes || authenticateCRL(der, pinnedRoots, time.Now()) != nil {
			os.Exit(1)
		}
		if _, err := io.WriteString(os.Stdout, "crl-authenticated\n"); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	os.Exit(run(os.Stdin, os.Stdout, time.Now()))
}
