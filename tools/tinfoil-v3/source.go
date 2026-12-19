package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

var badSource = errors.New("TEE_GUEST_SOURCE_REJECTED")

type sourceProof struct {
	Commit []byte `json:"commit"`
	Tree   []byte `json:"tree"`
}

// Match the Git object id in a signed release, not GitHub's rendering of a ref.
func objectID(kind string, data []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type gitPerson struct {
	Name  string    `json:"name"`
	Email string    `json:"email"`
	Date  time.Time `json:"date"`
}

func (p gitPerson) line() string { return fmt.Sprintf("%s <%s> %d ", p.Name, p.Email, p.Date.Unix()) }

func commitTree(raw []byte, id string) string {
	type object struct {
		SHA string `json:"sha"`
	}
	var c struct {
		SHA          string    `json:"sha"`
		Tree         object    `json:"tree"`
		Parents      []object  `json:"parents"`
		Author       gitPerson `json:"author"`
		Committer    gitPerson `json:"committer"`
		Message      string    `json:"message"`
		Verification struct {
			Signature string `json:"signature"`
			Payload   string `json:"payload"`
		} `json:"verification"`
	}
	if !commitID.MatchString(id) || len(raw) > 256<<10 || json.Unmarshal(raw, &c) != nil || c.SHA != id || !commitID.MatchString(c.Tree.SHA) || len(c.Parents) > 8 {
		return ""
	}
	prefix := "tree " + c.Tree.SHA + "\n"
	for _, p := range c.Parents {
		if !commitID.MatchString(p.SHA) {
			return ""
		}
		prefix += "parent " + p.SHA + "\n"
	}
	sig, payload := c.Verification.Signature, c.Verification.Payload
	if sig != "" || payload != "" {
		headers, message, ok := strings.Cut(payload, "\n\n")
		if !ok || !strings.HasPrefix(headers, prefix+"author ") || !strings.HasSuffix(sig, "\n") || strings.Contains(headers, "\ntree ") {
			return ""
		}
		signed := headers + "\ngpgsig " + strings.ReplaceAll(sig, "\n", "\n ") + "\n\n" + message
		if objectID("commit", []byte(signed)) == id {
			return c.Tree.SHA
		}
		return ""
	}
	// GitHub normalizes timestamps to UTC and strips the final newline.
	// Try a bounded set of original encodings for unsigned commits. There is
	// no trust in a guessed offset: require an exact object hash match.
	prefix += "author " + c.Author.line()
	middle := "\ncommitter " + c.Committer.line()
	if strings.ContainsAny(c.Author.line()+c.Committer.line(), "\n\r\x00") || len(prefix)+len(middle)+len(c.Message) > 8192 {
		return ""
	}
	var zones []string
	for offset := -12; offset <= 14; offset++ {
		zones = append(zones, fmt.Sprintf("%+03d00", offset))
	}
	for _, a := range zones {
		for _, b := range zones {
			body := []byte(prefix + a + middle + b + "\n\n" + c.Message)
			if objectID("commit", append(body, '\n')) == id || objectID("commit", body) == id {
				return c.Tree.SHA
			}
		}
	}
	return ""
}

type expectedEntry struct{ mode, id string }
type treeItem struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Kind string `json:"type"`
	SHA  string `json:"sha"`
}

func matchTree(raw []byte, id string, required map[string]expectedEntry) error {
	var t struct {
		SHA       string     `json:"sha"`
		Truncated *bool      `json:"truncated"`
		Tree      []treeItem `json:"tree"`
	}
	if !commitID.MatchString(id) || len(raw) > 1<<20 || json.Unmarshal(raw, &t) != nil || t.SHA != id || t.Truncated == nil || *t.Truncated || len(t.Tree) > 4096 {
		return badSource
	}
	kinds := map[string]string{"040000": "tree", "100644": "blob", "100755": "blob", "120000": "blob", "160000": "commit"}
	entries := map[string]expectedEntry{"": {"040000", id}}
	dirs := map[string][]treeItem{}
	for _, e := range t.Tree {
		if _, ok := entries[e.Path]; ok || e.Kind == "" || kinds[e.Mode] != e.Kind || !commitID.MatchString(e.SHA) || len(e.Path) > 4096 || strings.ContainsRune(e.Path, 0) {
			return badSource
		}
		for _, part := range strings.Split(e.Path, "/") {
			if part == "" || part == "." || part == ".." {
				return badSource
			}
		}
		entries[e.Path] = expectedEntry{e.Mode, e.SHA}
		dir := ""
		if idx := strings.LastIndexByte(e.Path, '/'); idx >= 0 {
			dir, e.Path = e.Path[:idx], e.Path[idx+1:]
		}
		if len(dirs[dir]) >= 1024 {
			return badSource
		}
		dirs[dir] = append(dirs[dir], e)
	}
	// Authenticate each directory, including every ancestor of required paths.
	for parent, list := range dirs {
		key := func(e treeItem) string {
			if e.Mode == "040000" {
				return e.Path + "/"
			}
			return e.Path
		}
		slices.SortFunc(list, func(a, b treeItem) int { return strings.Compare(key(a), key(b)) })
		var buf bytes.Buffer
		for _, e := range list {
			fmt.Fprintf(&buf, "%s %s\x00", strings.TrimPrefix(e.Mode, "0"), e.Path)
			digest, _ := hex.DecodeString(e.SHA)
			buf.Write(digest)
		}
		if entries[parent] != (expectedEntry{"040000", objectID("tree", buf.Bytes())}) {
			return badSource
		}
	}
	for path, want := range required {
		if entries[path] != want {
			return badSource
		}
	}
	return nil
}

func (s sourceProof) check(commit string, entries map[string]expectedEntry) error {
	return matchTree(s.Tree, commitTree(s.Commit, commit), entries)
}

func (s sourceProof) config(commit, model, variant string, blob, measured []byte) error {
	if !modelID.MatchString(model) || (variant != "" && variant != ".throughput") || !matchesSource(blob, measured) {
		return invalidConfig
	}
	return s.check(commit, map[string]expectedEntry{
		"model-configs/" + model + variant + ".json": {"100644", objectID("blob", blob)},
	})
}

// Source review is about behavior, not a deployment digest allowlist.
// Match the relevant files/subtrees through each independently authenticated
// build's commit. A config witness does not establish either code review.
func (s sourceProof) engine(commit string) error {
	inputs := map[string]expectedEntry{
		".github/workflows/containers.yml": {"100644", "35204179630bdc9aedc8356e3c7c2c8a8cc54774"},
		"docker-bake.hcl":                  {"100644", "de242ac39b89f7b4c90049fd9090deecf3a6d212"},
		"sidecar":                          {"040000", "f4045fdd587bf9639d3b0568b358b9933efb11cf"},
		"vllm/Dockerfile":                  {"100644", "d62650ff6439a73759953ccb1afffd24e43ca487"},
		"vllm/launch.py":                   {"100644", "257f5570caf946f893bd8c67456309941e70ba90"},
		"vllm/single_use":                  {"040000", "ce4998c569a7444296c0b3cd330ac411e69b5349"},
		"vllm/apply-patches.sh":            {"100755", "a8b7e3b147f4f93c86ac2a1b8c55b5c6bca1c959"},
		"vllm/patches":                     {"040000", "21fa3f7d8b954caffbde41ff6e37873e3cd804fc"},
		"vllm/requirements-audio.txt":      {"100644", "948624b93c6fc48e525763086bc3cc2c34638716"},
	}
	root := commitTree(s.Commit, commit)
	for _, models := range []string{"a03a2d2ff57db9dcb375db7424901be2eb2a1357", "aead263fe8af5545778537c3f7966424f15f7cb2"} {
		inputs["vllm/models"] = expectedEntry{"040000", models}
		if matchTree(s.Tree, root, inputs) == nil {
			return nil
		}
	}
	return badSource
}

func (s sourceProof) guest(commit string) error {
	return s.check(commit, map[string]expectedEntry{
		".github/workflows/release.yml": {"100644", "80cec63e28008dd677f1b1640464450578fd40c1"},
		"compiler":                      {"040000", "fb09a2878fa650f6d21c3f7d6fe71d01d82ee1cb"},
		"image":                         {"040000", "7fc82ff5b90bbe40dc0a7dbc824d2a6b4272599e"},
		"tinfoil/cmd":                   {"040000", "f5983fb2a99ec1f25c6e91bcfcba6303145532a8"},
		"tinfoil/internal":              {"040000", "2c8aee26eb0d8bfb968a59624a98d08417110e49"},
		"tinfoil/go.mod":                {"100644", "734c1f9f6b9b78969197279d288af7389f7877b2"},
		"tinfoil/go.sum":                {"100644", "f1b4428c5ff841840924c3e928c0a7e53d369fcb"},
	})
}
