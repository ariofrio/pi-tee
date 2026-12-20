package main

import (
	"bytes"
	_ "embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	publisher = "tinfoilsh/inference"
	imageName = "ghcr.io/" + publisher + "/vllm"
	release   = `v(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})`
)

var (
	modelID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	packPattern   = regexp.MustCompile(`^([a-f0-9]{64})_([1-9][0-9]*)_([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$`)
	repoPattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}/[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}@[0-9a-f]{40}$`)
	sha           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitID      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	refPattern    = regexp.MustCompile("^refs/tags/" + release + "$")
	guestPattern  = regexp.MustCompile("^" + release + `\+gpu@sha256:[0-9a-f]{64}$`)
	invalidConfig = errors.New("TEE_RUNTIME_CONFIG_REJECTED")
)

//go:embed profiles.json
var profileData []byte
var profiles []profile

func init() {
	if err := json.Unmarshal(profileData, &profiles, json.RejectUnknownMembers(true)); err != nil {
		panic(err)
	}
	// Expand only the exact locally reviewed alternative. Both launches
	// still require their own complete, release-authenticated config.
	for _, p := range profiles {
		if p.LongPrefillThreshold == "" {
			continue
		}
		i := slices.Index(p.Command, "--max-num-batched-tokens")
		if i < 0 || i+1 >= len(p.Command) {
			panic("missing prefill budget in local profile")
		}
		p.Command = slices.Insert(slices.Clone(p.Command), i+2, "--long-prefill-token-threshold", p.LongPrefillThreshold)
		profiles = append(profiles, p)
	}
}

type pack struct {
	Name   string `json:"name"`
	Repo   string `json:"repo"`
	MPK    string `json:"mpk"`
	Schema int    `json:"schema,omitzero"`
}

type profile struct {
	Models                                 []string
	Primary, Variant                       string
	CPUs, Memory, GPUs                     int
	ContainerMemory, Shm, Home, Tmp, Start string
	Packs                                  []int
	Isolated                               bool
	Paths, Command                         []string
	LongPrefillThreshold                   string
	Env                                    jsontext.Value
}

// RFC 8785 over the source blob, never over a re-encoding of the measured
// document. This schema has only safe integers; reject lossy number spellings.
func matchesSource(source, measured []byte) bool {
	if len(source) == 0 || len(source) > 1<<20 || len(measured) == 0 {
		return false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(source))
	for {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || dec.StackDepth() > 32 {
			return false
		}
		if tok.Kind() == '0' {
			n, err := strconv.ParseUint(tok.String(), 10, 53)
			if err != nil || strconv.FormatUint(n, 10) != tok.String() {
				return false
			}
		}
	}
	canon := jsontext.Value(bytes.Clone(source))
	return canon.Canonicalize() == nil && bytes.Equal(canon, measured)
}

// Expand a LOCAL field grammar, not a candidate deployment. The resulting
// object must agree with every field in the separately authenticated file.
func (p profile) expand(model string, packs []pack, guest, digest, ref, commit string) map[string]any {
	name := packs[0].Name
	path := "/tinfoil/mpk/mpk-" + strings.Split(packs[0].MPK, "_")[0]
	draft := ""
	if p.Isolated {
		path = "/tinfoil/models/" + name
		draft = "/tinfoil/models/" + packs[1].Name
		name = model
	}
	replace := strings.NewReplacer("$primary", path, "$draft", draft, "$served", model)
	cmd := slices.Clone(p.Command)
	for j, arg := range cmd {
		cmd[j] = replace.Replace(arg)
	}
	container := map[string]any{
		"name": name, "runtime": "nvidia", "gpus": "all", "restart": "always",
		"image":      imageName + "@sha256:" + digest,
		"provenance": map[string]any{"github": map[string]string{"commit": commit, "ref": ref, "repository": publisher, "repository_id": "1478504472", "workflow": "containers.yml"}},
		"cap_add":    []string{"SETUID", "SETGID", "KILL"}, "command": cmd, "env": p.Env,
		"tmpfs":       map[string]string{"/home/model": "size=" + p.Home + ",mode=0700,exec,uid=65534,gid=65534", "/tmp": "size=" + p.Tmp + ",mode=1777,exec"},
		"healthcheck": map[string]any{"interval": "30s", "timeout": "5s", "start_period": p.Start, "test": []string{"CMD", "curl", "-sf", "http://localhost:8001/health"}},
	}
	if p.Shm != "" {
		container["shm_size"] = p.Shm
	}
	if p.ContainerMemory != "" {
		container["memory"] = p.ContainerMemory
	}
	if p.Isolated {
		container["models"] = []string{packs[0].Name, packs[1].Name}
	}
	return map[string]any{
		"cpus": p.CPUs, "memory": p.Memory, "gpus": p.GPUs, "models": packs, "cvm-version": guest,
		"containers": []any{container}, "security": map[string]bool{"include-config-in-attestation": true},
		"shim": map[string]any{"authenticated": true, "drain_connections": true, "paths": p.Paths, "upstream-port": 8001, "authenticated-endpoints": []string{"/v1/chat/completions", "/v1/responses", "/tokenize", "/metrics"}},
	}
}

type selection struct {
	Image, Ref, Commit, Variant string
	GPUs                        int
}

func appraiseConfig(raw []byte, model string) (selection, error) {
	var bad selection
	var c struct {
		Version    string `json:"cvm-version"`
		CPUs       int    `json:"cpus"`
		Models     []pack `json:"models"`
		Containers []struct {
			Image      string `json:"image"`
			Provenance struct {
				Github struct {
					Commit string `json:"commit"`
					Ref    string `json:"ref"`
				} `json:"github"`
			} `json:"provenance"`
		} `json:"containers"`
	}
	if !modelID.MatchString(model) || !matchesSource(raw, raw) || json.Unmarshal(raw, &c) != nil || len(c.Containers) != 1 || len(c.Models) < 1 || len(c.Models) > 2 || !guestPattern.MatchString("v"+c.Version) {
		return bad, invalidConfig
	}
	gh := c.Containers[0].Provenance.Github
	image := strings.TrimPrefix(c.Containers[0].Image, imageName+"@sha256:")
	if !sha.MatchString(image) || !refPattern.MatchString(gh.Ref) || !commitID.MatchString(gh.Commit) {
		return bad, invalidConfig
	}
	seen := map[string]bool{}
	for _, m := range c.Models {
		parts := packPattern.FindStringSubmatch(m.MPK)
		if !modelID.MatchString(m.Name) || !repoPattern.MatchString(m.Repo) || parts == nil || seen[m.Name] || seen[parts[1]] || seen[parts[3]] {
			return bad, invalidConfig
		}
		offset, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil || offset%4096 != 0 || offset > 1<<50 {
			return bad, invalidConfig
		}
		seen[m.Name], seen[parts[1]], seen[parts[3]] = true, true, true
	}
	for _, p := range profiles {
		if !slices.Contains(p.Models, model) || p.Primary != c.Models[0].Name || p.CPUs != c.CPUs || len(c.Models) != len(p.Packs) || c.Models[0].Schema != p.Packs[0] {
			continue
		}
		if p.Isolated {
			suffix := "-assistant"
			if p.Packs[1] == 1 {
				suffix = "-dspark"
			}
			if c.Models[1].Schema != p.Packs[1] || c.Models[1].Name != c.Models[0].Name+suffix {
				continue
			}
		}
		allowed, err := json.Marshal(p.expand(model, c.Models, c.Version, image, gh.Ref, gh.Commit))
		if err == nil && matchesSource(allowed, raw) {
			return selection{image, gh.Ref, gh.Commit, p.Variant, p.GPUs}, nil
		}
	}
	return bad, invalidConfig
}
