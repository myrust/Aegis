package singbox

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// GenerateWireGuardKeyPair generates a valid RFC 7748 Curve25519 key pair for WireGuard/WARP.
func GenerateWireGuardKeyPair() (privateKeyBase64, publicKeyBase64 string, err error) {
	var privKey [32]byte
	if _, err = rand.Read(privKey[:]); err != nil {
		return "", "", fmt.Errorf("generating random key: %w", err)
	}

	// Clamp the private key for Curve25519 per WireGuard specification
	privKey[0] &= 248
	privKey[31] &= 127
	privKey[31] |= 64

	pubKey, err := curve25519.X25519(privKey[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("calculating public key: %w", err)
	}

	return base64.StdEncoding.EncodeToString(privKey[:]), base64.StdEncoding.EncodeToString(pubKey), nil
}
