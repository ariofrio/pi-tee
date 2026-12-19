package main

import (
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestCommitReconstruction(t *testing.T) {
	tree := strings.Repeat("1", 40)
	who := "Dev <dev@example.test> 1234567890 "
	id := objectID("commit", []byte("tree "+tree+"\nauthor "+who+"+0000\ncommitter "+who+"-0800\n\nrelease\n"))
	author := map[string]string{"name": "Dev", "email": "dev@example.test", "date": "2009-02-13T23:31:30Z"}
	raw, _ := json.Marshal(map[string]any{"sha": id, "tree": map[string]string{"sha": tree}, "message": "release", "parents": []any{}, "author": author, "committer": author})
	if commitTree(raw, id) != tree {
		t.Fatal("reconstructed content hash")
	}
	for _, field := range []string{"release", tree, "Dev", "dev@example.test", "2009"} {
		if commitTree([]byte(strings.Replace(string(raw), field, "changed", 1)), id) != "" {
			t.Errorf("accepted changed %s", field)
		}
	}
}

func syntheticTree(mode, kind, name, id string) (string, jsontext.Value) {
	digest, _ := hex.DecodeString(id)
	tree := objectID("tree", append([]byte(strings.TrimPrefix(mode, "0")+" "+name+"\x00"), digest...))
	raw, _ := json.Marshal(map[string]any{"sha": tree, "truncated": false, "tree": []any{map[string]string{"path": name, "mode": mode, "type": kind, "sha": id}}})
	return tree, raw
}

// One synthetic commit with a two-level tree. The proof authenticates a
// particular regular file, not an interchangeable blob from this repository.
func TestCompleteReleasePath(t *testing.T) {
	blob := syntheticConfig(t)
	child, leaf := syntheticTree("100644", "blob", "gpt-oss-120b.json", objectID("blob", blob))
	root, top := syntheticTree("040000", "tree", "model-configs", child)
	var dir, entry struct {
		Tree []map[string]any `json:"tree"`
	}
	if json.Unmarshal(top, &dir) != nil || json.Unmarshal(leaf, &entry) != nil {
		t.Fatal("tree construction")
	}
	entry.Tree[0]["path"] = "model-configs/gpt-oss-120b.json"
	tree, _ := json.Marshal(map[string]any{"sha": root, "truncated": false, "tree": append(dir.Tree, entry.Tree...)})
	who := "Dev <dev@example.test> 1234567890 +0000"
	id := objectID("commit", []byte("tree "+root+"\nauthor "+who+"\ncommitter "+who+"\n\nrelease\n"))
	author := map[string]string{"name": "Dev", "email": "dev@example.test", "date": "2009-02-13T23:31:30Z"}
	raw, _ := json.Marshal(map[string]any{"sha": id, "tree": map[string]string{"sha": root}, "message": "release", "parents": []any{}, "author": author, "committer": author})
	proof := sourceProof{raw, tree}
	if err := proof.config(id, "gpt-oss-120b", "", blob, blob); err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(blob), strings.Repeat("b", 64), strings.Repeat("f", 64), 1))
	for _, err := range []error{
		proof.config(id, "gpt-oss-120b", ".throughput", blob, blob),
		proof.config(id, "gpt-oss-safeguard-120b", "", blob, blob),
		proof.config(id, "gpt-oss-120b", "", changed, changed),
		proof.config(id, "gpt-oss-120b", "", blob, changed),
		proof.config(strings.Repeat("1", 40), "gpt-oss-120b", "", blob, blob),
		proof.engine(id), proof.guest(id),
	} {
		if err == nil {
			t.Fatal("accepted wrong path, blob, commit, pack or source role")
		}
	}
}

func TestGitPath(t *testing.T) {
	blob := objectID("blob", []byte("content"))
	for _, h := range []struct {
		mode, kind string
		ok         bool
	}{{"100644", "blob", true}, {"120000", "blob", false}, {"160000", "commit", false}, {"100644", "tree", false}} {
		id, raw := syntheticTree(h.mode, h.kind, "sample.json", blob)
		if (matchTree(raw, id, map[string]expectedEntry{"sample.json": {"100644", blob}}) == nil) != h.ok {
			t.Fatal(h)
		}
		for _, x := range []string{strings.Replace(string(raw), "false", "true", 1), strings.Replace(string(raw), blob, strings.Repeat("1", 40), 1), strings.Replace(string(raw), "sample.json", "../sample.json", 1), strings.Replace(string(raw), `"sha":`, `"sha":"","sha":`, 1)} {
			if matchTree([]byte(x), id, map[string]expectedEntry{"sample.json": {"100644", blob}}) == nil {
				t.Fatal("accepted malformed/ambiguous tree")
			}
		}
	}
}
