// Writes test vectors using only Go's standard library for hashing and signing.
// Run from the repository root: go -C interop run . ../tests/vectors
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	dir := os.Args[1]
	// Fixed public test seed. Never use it for real artifacts.
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{7}, 32))
	check(err)
	write := func(name string, b []byte) { check(os.WriteFile(filepath.Join(dir, name), b, 0o644)) }
	write("public.bin", key.PublicKey().Bytes())

	payload := bytes.Repeat([]byte("TSWB interop vector\n"), 50)
	write("payload.bin", payload)
	cmd := exec.Command("zstd", "-q", "-3", "-c")
	cmd.Stdin = bytes.NewReader(payload)
	packed, err := cmd.Output()
	check(err)

	for _, v := range []struct {
		name  string
		flags uint16
		body  []byte
	}{{"plain", 0, payload}, {"zstd", 1, packed}} {
		le := binary.LittleEndian
		h := []byte("TSWB")
		h = le.AppendUint16(h, 2)
		h = le.AppendUint16(h, v.flags)
		h = le.AppendUint32(h, 7)
		h = le.AppendUint64(h, uint64(len(v.body)))
		h = le.AppendUint64(h, uint64(len(payload)))
		digest := sha256.Sum256(payload)
		h = append(h, digest[:]...)

		region := append([]byte("tswb-v2-artifact\x00"), h...)
		sig, err := key.SignDeterministic(region, &mldsa.Options{})
		check(err)
		write(v.name+".tswb", append(h, v.body...))
		write(v.name+".sig", sig)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
