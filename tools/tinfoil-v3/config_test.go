package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestWholeFile(t *testing.T) {
	measured := []byte(`{"a":2,"b":[1,"ok"]}`)
	if !matchesSource([]byte(" { \"b\": [1,\"ok\"],\n\"a\":2 }"), measured) {
		t.Fatal("canonical source didn't match")
	}
	for _, bad := range []string{`{"a":1,"a":2,"b":[1,"ok"]}`, `{"a":2,"b":[1,"ok"],"extra":false}`, `{"a":2.00000000000000001,"b":[1,"ok"]}`, `{"a":2,"b":[1,"ok"]}{}`, `{"a":2,"b":[1,"\ud800"]}`, `{"a":2,"b":[1,"ok"],"\u0061":2}`} {
		if matchesSource([]byte(bad), measured) {
			t.Errorf("accepted %s", bad)
		}
	}
	if matchesSource(measured, append(measured, ' ')) {
		t.Fatal("normalized measured bytes")
	}
}

func syntheticConfig(t *testing.T) []byte {
	t.Helper()
	var p profile
	for _, x := range profiles {
		if x.GPUs == 1 && x.CPUs == 16 && len(x.Packs) == 1 {
			p = x
			break
		}
	}
	if p.GPUs == 0 {
		t.Fatal("no single GPU policy")
	}
	model := "gpt-oss-120b"
	root := strings.Repeat("b", 64)
	cfg := p.expand(model, []pack{{Name: "gpt-oss-120b", Repo: "example/weights@" + strings.Repeat("1", 40), MPK: root + "_4096_11111111-1111-4111-8111-111111111111"}}, "1.2.3+gpu@sha256:"+strings.Repeat("2", 64), strings.Repeat("3", 64), "refs/tags/v2.0.0", strings.Repeat("4", 40))
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v := jsontext.Value(raw)
	if err = v.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	return v
}
func TestProfileIsNotReleaseAuthority(t *testing.T) {
	raw := syntheticConfig(t)
	if _, err := appraiseConfig(raw, "gpt-oss-120b"); err != nil {
		t.Fatal(err)
	}
	if _, err := appraiseConfig(raw, "different"); err == nil {
		t.Fatal("cross-model")
	}
	renamed := bytes.ReplaceAll(raw, []byte("gpt-oss-120b"), []byte("gpt-oss-safeguard-120b"))
	if _, err := appraiseConfig(renamed, "gpt-oss-safeguard-120b"); err == nil {
		t.Fatal("reassigned profile")
	}
	for _, s := range [][2]string{{"SETGID", "SYS_ADMIN"}, {"KILL", "NET_ADMIN"}, {"unique", "shared"}, {"--port", "--trust-remote-code"}, {"strict", "permissive"}, {"65534", "0"}, {"localhost", "evil.test"}, {"containers.yml", "other.yml"}, {"\"security\":", "\"extra\":false,\"security\":"}, {"4096_", "4097_"}, {"\"cpus\"", "\"CPUs\""}, {"\"gpus\":1", "\"gpus\":2"}} {
		changed := bytes.Replace(raw, []byte(s[0]), []byte(s[1]), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal("mutation not exercised", s)
		}
		if _, err := appraiseConfig(changed, "gpt-oss-120b"); err == nil {
			t.Error("accepted", s)
		}
	}
	for _, token := range []string{strings.Repeat("b", 64), strings.Repeat("3", 64), strings.Repeat("1", 40)} {
		changed := bytes.ReplaceAll(raw, []byte(token), bytes.Repeat([]byte("a"), len(token)))
		if _, err := appraiseConfig(changed, "gpt-oss-120b"); err != nil {
			t.Fatal("must test individually allowed combination", err)
		}
		if matchesSource(raw, changed) {
			t.Fatal("accepted unshipped combination")
		}
	}
}
