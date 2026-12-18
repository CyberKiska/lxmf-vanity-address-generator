// Command gocheck checks rustbench vector using the public Reticulum fixture.
// It accepts only public fields. Never pass private keys on the command line.
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: gocheck <x25519-public-hex> <ed25519-public-hex> <address-hex>")
		os.Exit(2)
	}
	// Published RNS 1.4.2 golden input at the prototype's fixed test offset.
	var k, seed [32]byte
	for i := range k {
		k[i], seed[i] = byte(i), byte(i+32)
	}
	k[31] = 0x5f
	binary.LittleEndian.PutUint32(k[:4], binary.LittleEndian.Uint32(k[:4])+8000)
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	u := priv.PublicKey().Bytes()
	ed := ed25519.NewKeyFromSeed(seed[:])[32:]
	nh := sha256.Sum256([]byte("lxmf.delivery"))
	ih := sha256.Sum256(append(append([]byte{}, u...), ed...))
	addr := sha256.Sum256(append(append([]byte{}, nh[:10]...), ih[:16]...))
	if hex.EncodeToString(u) != os.Args[1] || hex.EncodeToString(ed) != os.Args[2] || hex.EncodeToString(addr[:16]) != os.Args[3] {
		fmt.Println("MISMATCH")
		os.Exit(1)
	}
	fmt.Println("ok: public keys and address match the Go standard library")
}
