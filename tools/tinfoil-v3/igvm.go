package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"hash"
	"hash/crc32"
	"strings"

	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/runtime"
)

const pageSize = 4096

var (
	badLaunch = errors.New("TEE_CVM_BUILD_REJECTED")
	le        = binary.LittleEndian
)

type manifest struct {
	Version string `json:"version"`
	Root    string `json:"root"`
	Kernel  string `json:"kernel"`
	Initrd  string `json:"initrd"`
	Raw     string `json:"raw"`
	IGVM    struct {
		runtime.Measurements
		SNP     string `json:"snp"`
		TDX     string `json:"tdx"`
		Cmdline string `json:"cmdline"`
	} `json:"igvm"`
}

func guestRelease(r collateral.Runtime) (manifest, string, error) {
	var m manifest
	if r.Repo != cvmRepo || !guestPattern.MatchString(r.Tag+"@sha256:"+r.Digest) || digestOf(r.Manifest) != r.Digest ||
		json.Unmarshal(r.Manifest, &m, json.RejectUnknownMembers(true)) != nil || m.Version != r.Tag || !sha.MatchString(m.Root) || m.IGVM.FormatVersion != 1 ||
		m.IGVM.SNPLaunch == nil || m.IGVM.TDXLaunch == nil || m.IGVM.Cmdline != "root=/dev/mapper/root roothash="+m.Root+" pci=nocrs pcie_ports=compat no5lvl no-kvmclock" {
		return m, "", badLaunch
	}
	regs := m.IGVM.TDXLaunch.Registers()
	for _, rtmr := range regs[1:] {
		if rtmr != strings.Repeat("0", 96) {
			return m, "", badLaunch
		}
	}
	base := "tinfoil-inference-" + r.Tag
	proof, err := guestBuild.authenticate(r.Bundle, "refs/tags/"+strings.TrimSuffix(r.Tag, "+gpu"), map[string]string{
		base + "-manifest.json": r.Digest, base + ".initrd": m.Initrd, base + ".vmlinuz": m.Kernel, base + ".raw": m.Raw,
		"tinfoil-snp-" + r.Tag + ".igvm": m.IGVM.SNP, "tinfoil-tdx-" + r.Tag + ".igvm": m.IGVM.TDX,
	})
	return m, proof.commit, err
}

type launch struct {
	tdx hash.Hash
	snp [48]byte
}

func newLaunch(tdx bool) *launch {
	m := &launch{}
	if tdx {
		m.tdx = sha512.New384()
	}
	return m
}
func (m *launch) sum() string {
	if m.tdx != nil {
		return hex.EncodeToString(m.tdx.Sum(nil))
	}
	return hex.EncodeToString(m.snp[:])
}

// TDH.MEM.PAGE.ADD / TDH.MR.EXTEND or SNP_LAUNCH_UPDATE PAGE_INFO.
// Parameter pages (kind 4) commit to an address but not host-supplied data.
func (m *launch) page(gpa uint64, kind byte, data []byte) {
	if m.tdx != nil {
		var record [128]byte
		copy(record[:], "MEM.PAGE.ADD")
		le.PutUint64(record[16:], gpa)
		m.tdx.Write(record[:])
		if kind == 4 {
			return
		}
		clear(record[:])
		copy(record[:], "MR.EXTEND")
		for offset := 0; offset < pageSize; offset += 256 {
			le.PutUint64(record[16:], gpa+uint64(offset))
			m.tdx.Write(record[:])
			m.tdx.Write(data[offset : offset+256])
		}
		return
	}
	var info [112]byte
	copy(info[:], m.snp[:])
	if kind == 1 || kind == 2 {
		contents := sha512.Sum384(data)
		copy(info[48:], contents[:])
	}
	info[96], info[98] = 112, kind
	le.PutUint64(info[104:], gpa)
	m.snp = sha512.Sum384(info[:])
}

type directive struct {
	kind    uint32
	payload []byte
}

func headers(image []byte) ([]directive, error) {
	if len(image) < 24 || len(image) > 32<<20 || string(image[:4]) != "IGVM" || le.Uint32(image[4:]) != 1 || le.Uint32(image[8:]) != 24 || int(le.Uint32(image[16:])) != len(image) {
		return nil, badLaunch
	}
	end := 24 + int(le.Uint32(image[12:]))
	if end <= 24 || end > 1<<20 || end > len(image) || (len(image)-end)%pageSize != 0 {
		return nil, badLaunch
	}
	crc := crc32.NewIEEE()
	crc.Write(image[:20])
	crc.Write(make([]byte, 4))
	crc.Write(image[24:end])
	if le.Uint32(image[20:]) != crc.Sum32() {
		return nil, badLaunch
	}
	var out []directive
	for p := 24; p < end; {
		if end-p < 8 || len(out) >= 16384 {
			return nil, badLaunch
		}
		kind, size := le.Uint32(image[p:]), int(le.Uint32(image[p+4:]))
		p += 8
		if size <= 0 || size > 24 || size > end-p {
			return nil, badLaunch
		}
		padded := (size + 7) &^ 7
		if p+padded > end || !allZero(image[p+size:p+padded]) {
			return nil, badLaunch
		}
		out = append(out, directive{kind, image[p : p+size]})
		p += padded
	}
	return out, nil
}
func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Only the reviewed compiler's fixed parameter layout is supported. The
// guest validates the host-provided map; it isn't part of the measurement.
func preamble(tdx bool) []directive {
	var ds []directive
	add := func(kind uint32, fields ...uint32) {
		var b []byte
		for _, v := range fields {
			b = le.AppendUint32(b, v)
		}
		ds = append(ds, directive{kind, b})
	}
	if tdx {
		add(1, 1, 0x10300, 0, 0)
	} else {
		add(1, 1, 0x10200, 0, 0)
		add(0x101, 0x30133, 0, 1, 0)
		for _, region := range [][2]uint32{{0, 2}, {0x1000000, 8}, {0x2e00000, 10}, {0x20000000, 2}} {
			add(0x305, region[0], 0, 1, region[1]<<20, 0, 0)
		}
	}
	for i, kind := range []uint32{0x307, 0x30c} {
		add(0x301, pageSize, 0, uint32(i), 0)
		add(kind, uint32(i), 0)
		add(0x303, 0xe1000+uint32(i)*pageSize, 0, 1, uint32(i))
	}
	return ds
}

func (m manifest) verifyLaunch(tdx bool, image, kernel []byte) error {
	digest, expected := m.IGVM.SNP, m.IGVM.SNPLaunch.Measurement
	if tdx {
		digest, expected = m.IGVM.TDX, m.IGVM.TDXLaunch.MRTD
	}
	if digestOf(image) != digest || digestOf(kernel) != m.Kernel {
		return badLaunch
	}
	ds, err := headers(image)
	prefix := preamble(tdx)
	if err != nil || len(ds) <= len(prefix) {
		return badLaunch
	}
	for i, want := range prefix {
		if ds[i].kind != want.kind || !bytes.Equal(ds[i].payload, want.payload) {
			return badLaunch
		}
	}
	first := 24 + int(le.Uint32(image[12:]))
	fold := newLaunch(tdx)
	fold.page(0xe1000, 4, nil)
	fold.page(0xe2000, 4, nil)
	var zero [pageSize]byte
	pages := map[uint64][]byte{}
	var next uint64
	var vmsa bool
	for i, d := range ds[len(prefix):] {
		b := d.payload
		if len(b) < 20 || le.Uint32(b[8:]) != 1 {
			return badLaunch
		}
		addr, off, flags := le.Uint64(b), int(le.Uint32(b[12:])), le.Uint32(b[16:])
		data := zero[:]
		if off != 0 {
			if off < first || off > len(image)-pageSize || (off-first)%pageSize != 0 {
				return badLaunch
			}
			data = image[off : off+pageSize]
		}
		if d.kind == 0x304 {
			if tdx || i+len(prefix) != len(ds)-1 || len(b) != 20 || flags != 0 || off == 0 || addr != 0xfffffffff000 {
				return badLaunch
			}
			fold.page(addr, 2, data)
			vmsa = true
			continue
		}
		if d.kind != 0x302 || len(b) != 24 || addr%pageSize != 0 || addr < next || addr >= 1<<32 || flags > 1 {
			return badLaunch
		}
		typ := le.Uint32(b[20:])
		kind := byte(1)
		if !tdx && (addr == 0xf0000 || addr == 0xf1000) {
			if addr == 0xf0000 {
				kind = 6
			} else {
				kind = 5
			}
			if typ != uint32(kind-4) || flags != 0 {
				return badLaunch
			}
		} else if typ != 0 {
			return badLaunch
		}
		count := 1
		if flags == 1 {
			if off != 0 || addr%(2<<20) != 0 {
				return badLaunch
			}
			count = 512
		}
		if len(pages)+count > 16384 {
			return badLaunch
		}
		for j := 0; j < count; j++ {
			if addr == 0xe1000 || addr == 0xe2000 {
				return badLaunch
			}
			pages[addr] = data
			fold.page(addr, kind, data)
			addr += pageSize
		}
		next = addr
	}
	if tdx == vmsa || fold.sum() != expected || (!tdx && (pages[0xf0000] == nil || pages[0xf1000] == nil)) {
		return badLaunch
	}
	return m.checkComponents(pages, kernel)
}

func (m manifest) checkComponents(pages map[uint64][]byte, kernel []byte) error {
	params, cmd := pages[0x7000], pages[0x20000]
	if len(params) != pageSize || len(cmd) != pageSize || len(kernel) < 0x264 || le.Uint32(params[0x228:]) != 0x20000 ||
		le.Uint32(params[0x218:]) != 0x20000000 || !bytes.HasPrefix(cmd, []byte(m.IGVM.Cmdline)) || !allZero(cmd[len(m.IGVM.Cmdline):]) {
		return badLaunch
	}
	setup := int(kernel[0x1f1])
	if setup == 0 {
		setup = 4
	}
	start := (setup + 1) * 512
	if start >= len(kernel) || !bytes.Equal(params[0x1f1:0x200], kernel[0x1f1:0x200]) {
		return badLaunch
	}
	// The protected-mode payload, not the discarded setup sectors, is loaded.
	check := func(base uint64, n int, digest string) bool {
		if n <= 0 || n > 32<<20 {
			return false
		}
		h := sha256.New()
		for ; n > 0; n -= pageSize {
			page := pages[base]
			if len(page) != pageSize || !allZero(page[min(n, pageSize):]) {
				return false
			}
			h.Write(page[:min(n, pageSize)])
			base += pageSize
		}
		return hex.EncodeToString(h.Sum(nil)) == digest
	}
	if !check(0x1000000, len(kernel)-start, digestOf(kernel[start:])) || !check(0x20000000, int(le.Uint32(params[0x21c:])), m.Initrd) {
		return badLaunch
	}
	return nil
}
