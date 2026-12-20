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
func TestKimiPrefillProfile(t *testing.T) {
	const model = "kimi-k3-1-pro"
	var p profile
	for _, candidate := range profiles {
		if candidate.Primary == model && !strings.Contains(strings.Join(candidate.Command, " "), "--long-prefill-token-threshold") {
			p = candidate
			break
		}
	}
	if p.Primary != model {
		t.Fatal("legacy profile missing")
	}
	packs := []pack{
		{Name: model, Repo: "example/base@" + strings.Repeat("1", 40), MPK: strings.Repeat("a", 64) + "_4096_11111111-1111-4111-8111-111111111111", Schema: 1},
		{Name: model + "-dspark", Repo: "example/draft@" + strings.Repeat("2", 40), MPK: strings.Repeat("b", 64) + "_8192_22222222-2222-4222-8222-222222222222", Schema: 1},
	}
	body, err := json.Marshal(p.expand(model, packs, "1.2.3+gpu@sha256:"+strings.Repeat("3", 64), strings.Repeat("4", 64), "refs/tags/v0.1.21", strings.Repeat("5", 40)))
	if err != nil {
		t.Fatal(err)
	}
	old := jsontext.Value(body)
	if err := old.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	const before = `"--max-num-batched-tokens","8192",`
	const flag = `"--long-prefill-token-threshold","6144",`
	add := func(pair string) []byte {
		return bytes.Replace(old, []byte(before), []byte(before+pair), 1)
	}
	next := add(flag)
	if matchesSource(old, next) || matchesSource(next, old) {
		t.Fatal("one launch must not witness the other")
	}
	for _, raw := range [][]byte{old, next} {
		if _, err := appraiseConfig(raw, model); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range [][]byte{add(flag + flag), add(strings.Replace(flag, "6144", "6145", 1)),
		add(strings.Replace(flag, "threshold", "threshold-adaptive", 1)),
		bytes.Replace(old, []byte(before), []byte(flag+before), 1),
		bytes.Replace(next, []byte(`"8192"`), []byte(`"16384"`), 1)} {
		if _, err := appraiseConfig(raw, model); err != invalidConfig {
			t.Error("accepted unreviewed launch")
		}
	}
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
