// Package crypto provides cryptographic utilities.
package crypto

import (
	"crypto/sha256"
	"encoding/hex"
)

// SHA256Hash returns the hex-encoded SHA256 hash of the input.
func SHA256Hash(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

// SHA256HashBytes returns the raw SHA256 hash bytes.
func SHA256HashBytes(data string) []byte {
	h := sha256.Sum256([]byte(data))
	return h[:]
}
