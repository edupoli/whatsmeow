package mobileauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Encrypt builds the ENC envelope the WhatsApp registration endpoint expects:
// X25519(ephemeral, server) -> AES-256-GCM with a zero nonce, base64url WITH
// padding. The padded envelope is what the native client sends.
func Encrypt(plain []byte) (string, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(registrationPublicKey[:])
	if err != nil {
		return "", err
	}
	shared, err := ephemeral.ECDH(serverPub)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(shared)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, make([]byte, gcm.NonceSize()), plain, nil)
	envelope := append(ephemeral.PublicKey().Bytes(), ciphertext...)
	return base64.URLEncoding.EncodeToString(envelope), nil
}

// RegistrationToken is the iOS token: md5(secret + hex(md5(version)) + national).
func RegistrationToken(version, national string) string {
	versionHash := md5.Sum([]byte(version))
	sum := md5.Sum([]byte(iosRegistrationSecret + hex.EncodeToString(versionHash[:]) + national))
	return hex.EncodeToString(sum[:])
}

// PercentEncode turns the 16-byte identity id into the %XX form the native
// client sends in `id`.
func PercentEncode(raw []byte) string {
	var b strings.Builder
	for _, value := range raw {
		fmt.Fprintf(&b, "%%%02X", value)
	}
	return b.String()
}

func b64NoPad(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

// IntToBytes is the reference's big-endian fixed-width encoder.
func IntToBytes(value uint32, size int) []byte {
	out := make([]byte, size)
	for i := size - 1; i >= 0; i-- {
		out[i] = byte(value)
		value >>= 8
	}
	return out
}
