package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
)

const (
	manifestType = "application/vnd.oci.image.manifest.v1+json"
	configType   = "application/vnd.oci.image.config.v1+json"
	layerType    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

var badImage = errors.New("TEE_CONTAINER_BUILD_REJECTED")

// Inherited process environment of the reviewed vLLM base. No aliases,
// extra loader variables or duplicate overrides.
var imageEnv = []string{
	"PATH=/usr/local/cuda/bin:/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"NVARCH=x86_64",
	"NVIDIA_REQUIRE_CUDA=cuda>=13.2 brand=unknown,driver>=535,driver<536 brand=grid,driver>=535,driver<536 brand=tesla,driver>=535,driver<536 brand=nvidia,driver>=535,driver<536 brand=quadro,driver>=535,driver<536 brand=quadrortx,driver>=535,driver<536 brand=nvidiartx,driver>=535,driver<536 brand=vapps,driver>=535,driver<536 brand=vpc,driver>=535,driver<536 brand=vcs,driver>=535,driver<536 brand=vws,driver>=535,driver<536 brand=cloudgaming,driver>=535,driver<536 brand=unknown,driver>=570,driver<571 brand=grid,driver>=570,driver<571 brand=tesla,driver>=570,driver<571 brand=nvidia,driver>=570,driver<571 brand=quadro,driver>=570,driver<571 brand=quadrortx,driver>=570,driver<571 brand=nvidiartx,driver>=570,driver<571 brand=vapps,driver>=570,driver<571 brand=vpc,driver>=570,driver<571 brand=vcs,driver>=570,driver<571 brand=vws,driver>=570,driver<571 brand=cloudgaming,driver>=570,driver<571 brand=unknown,driver>=580,driver<581 brand=grid,driver>=580,driver<581 brand=tesla,driver>=580,driver<581 brand=nvidia,driver>=580,driver<581 brand=quadro,driver>=580,driver<581 brand=quadrortx,driver>=580,driver<581 brand=nvidiartx,driver>=580,driver<581 brand=vapps,driver>=580,driver<581 brand=vpc,driver>=580,driver<581 brand=vcs,driver>=580,driver<581 brand=vws,driver>=580,driver<581 brand=cloudgaming,driver>=580,driver<581 brand=unknown,driver>=590,driver<591 brand=grid,driver>=590,driver<591 brand=tesla,driver>=590,driver<591 brand=nvidia,driver>=590,driver<591 brand=quadro,driver>=590,driver<591 brand=quadrortx,driver>=590,driver<591 brand=nvidiartx,driver>=590,driver<591 brand=vapps,driver>=590,driver<591 brand=vpc,driver>=590,driver<591 brand=vcs,driver>=590,driver<591 brand=vws,driver>=590,driver<591 brand=cloudgaming,driver>=590,driver<591",
	"NV_CUDA_CUDART_VERSION=13.2.75-1",
	"CUDA_VERSION=13.2.1",
	"LD_LIBRARY_PATH=/usr/local/nvidia/lib64:/usr/local/cuda/lib64:/usr/local/cuda/lib64:/usr/local/nvidia/lib:/usr/local/nvidia/lib64:/usr/local/cuda/lib64",
	"NVIDIA_VISIBLE_DEVICES=all",
	"NVIDIA_DRIVER_CAPABILITIES=compute,utility",
	"DEBIAN_FRONTEND=noninteractive",
	"CUDA_HOME=/usr/local/cuda",
	"CRIU_CUDA_PLUGIN_DIR=/usr/local/lib/criu",
	"UV_HTTP_TIMEOUT=500",
	"UV_INDEX_STRATEGY=unsafe-best-match",
	"UV_LINK_MODE=copy",
	"UV_PYTHON_INSTALL_DIR=/opt/uv/python",
	"UV_CACHE_DIR=/opt/uv/cache",
	"UV_COMPILE_BYTECODE=1",
	"UV_OVERRIDE=/etc/uv-overrides.txt",
	"VLLM_ENABLE_CUDA_COMPATIBILITY=0",
	"VLLM_CUDA_COMPATIBILITY_PATH=/usr/local/cuda/compat",
	"TORCH_CUDA_ARCH_LIST=7.5 8.0 8.6 8.9 9.0 10.0 12.0",
	"VLLM_USAGE_SOURCE=production-docker-image",
	"VLLM_BUILD_COMMIT=4cc0dd4cb95e7cbe783e2532778520cfda95b914",
	"VLLM_BUILD_PIPELINE=019d130e-464e-4ff7-b84b-492992c0c06b",
	"VLLM_BUILD_URL=https://buildkite.com/vllm/release-v2/builds/12492",
	"VLLM_IMAGE_TAG=vllm/vllm-openai:v0.35.0",
	"PYTHONNOUSERSITE=1",
	"VLLM_NO_USAGE_STATS=1",
}

type descriptor struct {
	Type   string `json:"mediaType"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

func taggedDigest(s string) bool { return strings.HasPrefix(s, "sha256:") && sha.MatchString(s[7:]) }

func checkImage(digest string, raw, config []byte) error {
	var m struct {
		Schema int          `json:"schemaVersion"`
		Type   string       `json:"mediaType"`
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	var c struct {
		OS      string         `json:"os"`
		Arch    string         `json:"architecture"`
		Created string         `json:"created"`
		History jsontext.Value `json:"history"`
		Config  struct {
			Entrypoint []string          `json:"Entrypoint"`
			Env        []string          `json:"Env"`
			WorkingDir string            `json:"WorkingDir"`
			Labels     map[string]string `json:"Labels"`
			OnBuild    jsontext.Value    `json:"OnBuild"`
		} `json:"config"`
		Root struct {
			Type string   `json:"type"`
			IDs  []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	strict := json.RejectUnknownMembers(true)
	if len(raw) > 256<<10 || len(config) > 256<<10 || digestOf(raw) != digest || json.Unmarshal(raw, &m, strict) != nil || m.Schema != 2 || m.Type != manifestType ||
		m.Config != (descriptor{configType, "sha256:" + digestOf(config), int64(len(config))}) || len(m.Layers) < 1 || len(m.Layers) > 128 ||
		json.Unmarshal(config, &c, strict) != nil || c.OS != "linux" || c.Arch != "amd64" || c.Root.Type != "layers" || len(c.Root.IDs) != len(m.Layers) ||
		!slices.Equal(c.Config.Env, imageEnv) || !slices.Equal(c.Config.Entrypoint, []string{"python3", "-I", "/opt/tinfoil/launch.py"}) ||
		c.Config.WorkingDir != "/vllm-workspace" || string(c.Config.OnBuild) != "null" {
		return badImage
	}
	// Repeated empty layers are legal; conflicting descriptors aren't.
	type layer struct {
		size int64
		diff string
	}
	seen := map[string]layer{}
	for i, d := range m.Layers {
		v := layer{d.Size, c.Root.IDs[i]}
		if old, ok := seen[d.Digest]; (ok && old != v) || d.Type != layerType || !taggedDigest(d.Digest) || !taggedDigest(v.diff) || d.Size < 1 || d.Size > 64<<30 {
			return badImage
		}
		seen[d.Digest] = v
	}
	return nil
}
