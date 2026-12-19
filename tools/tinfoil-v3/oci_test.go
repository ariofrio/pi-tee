package main

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestOCIProcess(t *testing.T) {
	c := map[string]any{"Env": imageEnv, "Entrypoint": []string{"python3", "-I", "/opt/tinfoil/launch.py"}, "WorkingDir": "/vllm-workspace", "OnBuild": nil, "Labels": map[string]string{"test": "label"}}
	for _, k := range []string{"", "User", "Healthcheck", "Entrypoint", "Cmd", "Shell", "Volumes", "WorkingDir", "Env", "OnBuild", "user", "env"} {
		prev, exists := c[k]
		if k != "" {
			c[k] = []string{"LD_PRELOAD=/unsafe"}
		}
		b, _ := json.Marshal(c)
		config, _ := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": c, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + strings.Repeat("c", 64)}}})
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "config": descriptor{configType, "sha256:" + digestOf(config), int64(len(config))}, "layers": []descriptor{{layerType, "sha256:" + digestOf(b), 123}}})
		if (checkImage(digestOf(raw), raw, config) == nil) != (k == "") {
			t.Fatal("wrong outcome", k)
		}
		if checkImage(digestOf(raw), raw, append(config, ' ')) == nil || checkImage(digestOf(config), raw, config) == nil {
			t.Fatal("unbound image")
		}
		if exists {
			c[k] = prev
		} else {
			delete(c, k)
		}
	}
}
