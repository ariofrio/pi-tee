package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestNativeBoundary(t *testing.T) {
	for _, v := range []string{`{"model":"sample","model":"other"}`, `{"extra":true}`, `null`, `{"envelope":{"bad":"sensitive"}}`, `{}{}`} {
		var out bytes.Buffer
		if run(strings.NewReader(v), &out, time.Now()) == 0 || strings.Contains(out.String(), "sensitive") || !strings.HasPrefix(out.String(), "TEE_") {
			t.Fatal("expected fixed rejection code")
		}
	}
}
