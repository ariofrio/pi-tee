package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"testing"
)

func TestLaunchRecords(t *testing.T) {
	add := make([]byte, 128)
	copy(add, "MEM.PAGE.ADD")
	add[17] = 0x10
	expected := sha512.Sum384(add)
	m := newLaunch(true)
	m.page(0x1000, 4, nil)
	if m.sum() != hex.EncodeToString(expected[:]) {
		t.Fatal("parameter must add but not extend")
	}
	normal := newLaunch(true)
	normal.page(0x1000, 1, make([]byte, 4096))
	if normal.sum() == m.sum() {
		t.Fatal("ignored measured page")
	}
	info := make([]byte, 112)
	info[96] = 112
	info[98] = 4
	info[105] = 0x10
	expected = sha512.Sum384(info)
	snp := newLaunch(false)
	snp.page(0x1000, 4, nil)
	if snp.sum() != hex.EncodeToString(expected[:]) {
		t.Fatal("SNP parameter")
	}
}
func TestIGVMHeaders(t *testing.T) {
	data := make([]byte, 48)
	for i, x := range []uint32{0x4d564749, 1, 24, 24, 48, 0, 1, 16, 1, 0x10300, 0, 0} {
		binary.LittleEndian.PutUint32(data[i*4:], x)
	}
	binary.LittleEndian.PutUint32(data[20:], crc32.ChecksumIEEE(data))
	if _, err := headers(data); err != nil {
		t.Fatal(err)
	}
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		if _, err := headers(bad); err == nil {
			t.Fatalf("mutated header %d", i)
		}
	}
}
