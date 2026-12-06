package mobileauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"go.mau.fi/libsignal/ecc"
)

// Encrypt builds the ENC envelope the registration endpoint expects:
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
func RegistrationToken(version, national string, business bool) string {
	secret := iosRegistrationSecret
	if business {
		secret = iosBusinessRegistrationSecret
	}
	versionHash := md5.Sum([]byte(version))
	sum := md5.Sum([]byte(secret + hex.EncodeToString(versionHash[:]) + national))
	return hex.EncodeToString(sum[:])
}

// PercentEncode turns raw bytes into the %XX form the native client sends in
// `id` and `backup_token`. Uppercase, as Java's toUrlHex.
func PercentEncode(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw) * 3)
	for _, value := range raw {
		const hexDigits = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(hexDigits[value>>4])
		b.WriteByte(hexDigits[value&0x0f])
	}
	return b.String()
}

func b64NoPad(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func b64Pad(raw []byte) string {
	return base64.URLEncoding.EncodeToString(raw)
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

// signBytes runs the same XEdDSA construction Store.sign uses, over arbitrary
// bytes rather than the 0x05-prefixed public key form.
func signBytes(identityPriv, message []byte) ([]byte, error) {
	if len(identityPriv) != 32 {
		return nil, fmt.Errorf("mobileauth: identity private key is not 32 bytes")
	}
	var priv [32]byte
	copy(priv[:], identityPriv)
	sig := ecc.CalculateSignature(ecc.NewDjbECPrivateKey(priv), message)
	return sig[:], nil
}

// --- minimal protobuf writer, used by the Business verified-name certificate ---

func pbVarint(value uint64) []byte {
	var out []byte
	for value > 0x7f {
		out = append(out, byte(value&0x7f)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}

func pbLenField(field int, buf []byte) []byte {
	out := pbVarint(uint64(field<<3 | 2))
	out = append(out, pbVarint(uint64(len(buf)))...)
	return append(out, buf...)
}

func pbVarintField(field int, value uint64) []byte {
	out := pbVarint(uint64(field << 3))
	return append(out, pbVarint(value)...)
}

// verifiedNameCertificate builds the self-signed Business certificate or
// returns "" for a consumer registration.
func verifiedNameCertificate(state *State) (string, error) {
	if !state.Device.Business {
		return "", nil
	}
	serialBytes := randomBytes(8)
	serialBytes[0] &= 0x7f
	serial := binary.BigEndian.Uint64(serialBytes)

	details := pbVarintField(1, serial)
	details = append(details, pbLenField(2, []byte("smb:wa"))...)
	details = append(details, pbLenField(4, nil)...)

	signature, err := signBytes(state.IdentityPrivate, details)
	if err != nil {
		return "", err
	}
	cert := pbLenField(1, details)
	cert = append(cert, pbLenField(2, signature)...)
	return b64Pad(cert), nil
}
