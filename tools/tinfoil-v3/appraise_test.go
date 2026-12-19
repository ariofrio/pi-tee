package main

import (
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"strings"
	"testing"
	"time"
)

func TestReleaseTagAndGPUVariant(t *testing.T) {
	for _, x := range []struct {
		ref, subject, tag string
		ok                bool
	}{
		{"v1.2.3", "tinfoil-inference-v1.2.3+gpu-manifest.json", "v1.2.3+gpu", true},
		{"v1.2.3", "tinfoil-inference-v1.2.3-manifest.json", "v1.2.3+gpu", false},
		{"v1.2.3", "tinfoil-inference-v1.2.3+cpu-manifest.json", "v1.2.3+cpu", false},
		{"v1.2.3+gpu", "tinfoil-inference-v1.2.3+gpu-manifest.json", "v1.2.3+gpu", false},
	} {
		if gpuVariant(x.ref, x.subject, x.tag) != x.ok {
			t.Fatal(x)
		}
	}
}

func TestFreshness(t *testing.T) {
	now := time.Unix(2000000000, 0)
	for _, d := range []time.Duration{-maxAge - time.Second, -maxAge, 0, skew, skew + time.Second} {
		if fresh(now, now.Add(d)) != (d >= -maxAge && d <= skew) {
			t.Fatal(d)
		}
	}
	c := collateral.ConfigEndorsement{Config: syntheticConfig(t)}
	if _, err := receipt(c, "sample", now); err == nil {
		t.Fatal("missing receipt")
	}
}
func TestProductionAndCPU(t *testing.T) {
	for _, s := range []string{"amd-genoa-dev", "intel-prod-override", "amd-turin-prod-tsme", ""} {
		if productionPolicy(s) {
			t.Fatal(s)
		}
	}
	b := make([]byte, 1184)
	b[0] = 3
	copy(b[0x188:], []byte{0x1a, 2, 1})
	if _, err := snpCPU(b); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][]byte{b[:1183], make([]byte, 1184), []byte(strings.Repeat("x", 10))} {
		if _, err := snpCPU(v); err == nil {
			t.Fatal("version/length")
		}
	}
}
