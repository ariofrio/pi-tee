package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
	"testing"
)

// Build a new Git root and matching unsigned commit after every mutation.
// Reject the changed behavior, not merely a stale hash or malformed proof.
func checkoutProof(t *testing.T, root checkout) (sourceProof, string) {
	t.Helper()
	var items []treeItem
	var buf bytes.Buffer
	named := map[string]treeItem{}
	for name, e := range root {
		kind := "blob"
		key := name
		if e.mode == "040000" {
			kind = "tree"
			key += "/"
		}
		named[key] = treeItem{name, e.mode, kind, e.id}
	}
	for _, key := range slices.Sorted(maps.Keys(named)) {
		item := named[key]
		items = append(items, item)
		buf.WriteString(strings.TrimPrefix(item.Mode, "0") + " " + item.Path + "\x00")
		b, err := hex.DecodeString(item.SHA)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(b)
	}
	tree := objectID("tree", buf.Bytes())
	treeRaw, err := json.Marshal(map[string]any{"sha": tree, "tree": items, "truncated": false})
	if err != nil {
		t.Fatal(err)
	}
	who := "Dev <dev@example.test> 1234567890 +0000"
	id := objectID("commit", []byte("tree "+tree+"\nauthor "+who+"\ncommitter "+who+"\n\nreview\n"))
	person := map[string]string{"name": "Dev", "email": "dev@example.test", "date": "2009-02-13T23:31:30Z"}
	raw, err := json.Marshal(map[string]any{"sha": id, "tree": map[string]string{"sha": tree}, "message": "review", "author": person, "committer": person})
	if err != nil {
		t.Fatal(err)
	}
	return sourceProof{raw, treeRaw}, id
}

func TestBuildInputsAreClosed(t *testing.T) {
	for _, tc := range []struct {
		base  checkout
		check func(sourceProof, string) error
		data  string
	}{{guestInputs, sourceProof.guest, "docs"}, {engines[0], sourceProof.engine, "model-configs"}, {engines[1], sourceProof.engine, "model-configs"}} {
		check := func(root checkout, valid bool, label string) {
			t.Helper()
			proof, id := checkoutProof(t, root)
			if (tc.check(proof, id) == nil) != valid {
				t.Errorf("unexpected verdict: %s", label)
			}
		}
		root := maps.Clone(tc.base)
		root["README.md"] = expectedEntry{"100644", objectID("blob", []byte("documentation"))}
		check(root, true, "documentation-only change")
		for name, e := range tc.base {
			changed := maps.Clone(root)
			changed[name] = expectedEntry{e.mode, objectID("blob", []byte("changed input"))}
			check(changed, false, name)
			delete(changed, name)
			check(changed, false, "missing "+name)
		}
		for _, name := range []string{".gitmodules", ".env", "docker-bake.override.hcl", "compose.yaml", "go.work", ".cargo", "result-gpu"} {
			changed := maps.Clone(root)
			changed[name] = root["README.md"]
			check(changed, false, "new "+name)
		}
		root["README.md"] = expectedEntry{"120000", objectID("blob", []byte("Dockerfile"))}
		check(root, false, "link")
		root[tc.data] = expectedEntry{"040000", objectID("tree", nil)}
		delete(root, "README.md")
		check(root, false, "unopened data")
	}
	mixed := maps.Clone(engines[0])
	mixed["vllm"] = engines[1]["vllm"]
	p, id := checkoutProof(t, mixed)
	if p.engine(id) == nil {
		t.Fatal("accepted mixed contexts")
	}
}
