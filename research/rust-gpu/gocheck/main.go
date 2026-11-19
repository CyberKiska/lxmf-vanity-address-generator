// Command gocheck recomputes an X25519 public key and lxmf.delivery address with the
// Go standard library and compares them with a prototype's output.
//
// usage: gocheck <x25519-private-hex> <ed25519-seed-hex> <x25519-public-hex> <address-hex>
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: gocheck <x25519-private-hex> <ed25519-seed-hex> <x25519-public-hex> <address-hex>")
		os.Exit(2)
	}
	k, err1 := hex.DecodeString(os.Args[1])
	seed, err2 := hex.DecodeString(os.Args[2])
	if err1 != nil || err2 != nil || len(seed) != ed25519.SeedSize {
		fmt.Fprintln(os.Stderr, "invalid hex input")
		os.Exit(2)
	}
	priv, err := ecdh.X25519().NewPrivateKey(k)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	u := priv.PublicKey().Bytes()
	ed := ed25519.NewKeyFromSeed(seed)[32:]
	nh := sha256.Sum256([]byte("lxmf.delivery"))
	ih := sha256.Sum256(append(append([]byte{}, u...), ed...))
	addr := sha256.Sum256(append(append([]byte{}, nh[:10]...), ih[:16]...))
	if hex.EncodeToString(u) != os.Args[3] || hex.EncodeToString(addr[:16]) != os.Args[4] {
		fmt.Println("MISMATCH")
		os.Exit(1)
	}
	fmt.Println("ok: public key and address match the Go standard library")
}
