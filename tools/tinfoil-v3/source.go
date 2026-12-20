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
	return authenticateTree(raw, id, func(entries map[string]expectedEntry) bool {
		for path, want := range required {
			if entries[path] != want {
				return false
			}
		}
		return true
	})
}

func authenticateTree(raw []byte, id string, accept func(map[string]expectedEntry) bool) error {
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
	if !accept(entries) {
		return badSource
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

// Require a closed checkout, not just selected positive paths. For example,
// buildx discovers extra Bake files implicitly. Reviewed subtree IDs cover
// every nested name, executable bit, symlink target and file body. Neither
// release commits nor deployment/measurement digests are pinned here.
type checkout map[string]expectedEntry

func (want checkout) accepts(entries map[string]expectedEntry, dataDir, extension string) bool {
	opened := false
	for path, expected := range want {
		if entries[path] != expected {
			return false
		}
	}
	for path, entry := range entries {
		if path == "" {
			continue
		}
		name, suffix, nested := strings.Cut(path, "/")
		if _, reviewed := want[name]; reviewed {
			continue
		}
		// These are outside the build contexts. Never let them introduce
		// checkout controls, symlinks, executable files or nested trees.
		if path == "README.md" && entry.mode == "100644" {
			continue
		}
		if name != dataDir {
			return false
		}
		if !nested {
			if entry.mode != "040000" {
				return false
			}
			continue
		}
		if entry.mode != "100644" || strings.Contains(suffix, "/") || !strings.HasSuffix(suffix, extension) {
			return false
		}
		opened = true
	}
	// The API cannot omit the subtree and hide a non-data entry.
	_, present := entries[dataDir]
	return !present || opened
}

var guestInputs = checkout{
	".gitattributes":    {"100644", "fe19a011a0c06c1617392ffdc25cf39eb718c754"},
	".github":           {"040000", "4925cd3f031cd518a9fcece3e4e9ae987334e0c2"},
	".gitignore":        {"100644", "5fdfdac955ddfa91be15195460b135602904c11a"},
	"AGENTS.md":         {"100644", "15b6e6eaf93cc2efcad1a8eac1a38fe6c56cabd4"},
	"Cargo.lock":        {"100644", "f2af132b23a8928b281ae7845679f17cbde82d73"},
	"Cargo.toml":        {"100644", "f6e3792f61aaea885fd6ce3d60a6ba582a7ac04c"},
	"LICENSE":           {"100644", "0ad25db4bd1d86c452db3f9602ccdbe172438f52"},
	"compiler":          {"040000", "fb09a2878fa650f6d21c3f7d6fe71d01d82ee1cb"},
	"default.nix":       {"100644", "6b3668fc98d0e76488896cb93f7a07962c2e239e"},
	"deny.toml":         {"100644", "8872fbc48d18411ad01b04c61e6b63e01c2fe889"},
	"firmware":          {"040000", "dc81abfa9e893d34cb4353170a12f733b6523c96"},
	"image":             {"040000", "7fc82ff5b90bbe40dc0a7dbc824d2a6b4272599e"},
	"kernel":            {"040000", "260020246fda43405a4a9240f7ebf8759d6dc09f"},
	"nix":               {"040000", "e82566bae31c6164d579cedeb0cc574529b7b746"},
	"nixpkgs.lock.json": {"100644", "76ac3c8005816e3d2130ed0ef7471d7a8b1ca546"},
	"platform":          {"040000", "3be2d437ea7712a4f3e5dd1f61d9678f20336f4a"},
	"repart.d":          {"040000", "5e592db62f3b64670b53e0ca180e7accdece7e38"},
	"tinfoil":           {"040000", "da3fc6766c7c6ff69d4128aa3e505011ec0c6940"},
}

// Keep each reviewed context set coherent, including the workflow
// scripts and pre-push test contexts. A config witness is not an engine.
func engineInputs(github, sidecar, tests, vllm string) checkout {
	return checkout{
		".github":         {"040000", github},
		".gitignore":      {"100644", "c18dd8d83ceed1806b50b0aaa46beb7e335fff13"},
		"LICENSE":         {"100644", "0ad25db4bd1d86c452db3f9602ccdbe172438f52"},
		"audio":           {"040000", "785db60010bb06361d7cddc673888dd1355c81db"},
		"docker-bake.hcl": {"100644", "de242ac39b89f7b4c90049fd9090deecf3a6d212"},
		"sidecar":         {"040000", sidecar},
		"tests":           {"040000", tests},
		"vllm":            {"040000", vllm},
	}
}

var engines = []checkout{
	engineInputs("ac365175467dafde80f694f124ee8ee2d0f5ce71", "f4045fdd587bf9639d3b0568b358b9933efb11cf", "fea4fc5a544b4df554ebf0b934837c2a3e9df52a", "5e71294f4f478d06f9c6055d12041efa2cb55b7b"),
	engineInputs("257042e80488dc1eb14675ef47eab068ae4f8a62", "f4045fdd587bf9639d3b0568b358b9933efb11cf", "3c21c7811d08a922b288505cbe858498892458dd", "dcdee00a845890c93134acb6962d84a2b8cdcc1a"),
	engineInputs("257042e80488dc1eb14675ef47eab068ae4f8a62", "e19f5e5cc1dfbbe1d4ee91048d64c6136ca3cef5", "69292be6abbd6f309624f12608c0e5caefda165f", "8842ccf2ce42d1df240862ff05c93ed89e1eac0d"),
	engineInputs("257042e80488dc1eb14675ef47eab068ae4f8a62", "4ab0e62f00c149c61702dba18a2692b7f465f246", "0166c75aac662a68af38212c28b2aba0790bf0ac", "62fdf67fd96d096c9d8abae039c86902f34381c8"),
}

func (s sourceProof) engine(commit string) error {
	return authenticateTree(s.Tree, commitTree(s.Commit, commit), func(entries map[string]expectedEntry) bool {
		return slices.ContainsFunc(engines, func(inputs checkout) bool { return inputs.accepts(entries, "model-configs", ".json") })
	})
}

func (s sourceProof) guest(commit string) error {
	return authenticateTree(s.Tree, commitTree(s.Commit, commit), func(entries map[string]expectedEntry) bool {
		return guestInputs.accepts(entries, "docs", ".md")
	})
}
