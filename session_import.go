package whatsmeow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/util/random"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waAdv"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/keys"
)

// registrationSessionFile is the subset of a whalibmob <number>.json that is
// needed to take over a primary device registered through the Mobile API.
type registrationSessionFile struct {
	PhoneNumber     string      `json:"phoneNumber"`
	NoiseKeyPair    keyPairJSON `json:"noiseKeyPair"`
	IdentityKeyPair keyPairJSON `json:"identityKeyPair"`
	SignedPreKey    struct {
		ID        uint32 `json:"id"`
		Private   string `json:"private"`
		Public    string `json:"public"`
		Signature string `json:"signature"`
	} `json:"signedPreKey"`
	RegistrationID uint32 `json:"registrationId"`
	Registered     bool   `json:"registered"`
	AdvIdentity    string `json:"advIdentity"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	Device         struct {
		OS       string `json:"os"`
		Business bool   `json:"business"`
	} `json:"device"`
}

type keyPairJSON struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

// ParseRegistrationSession turns a whalibmob session file into the device the
// WhatsApp servers already registered. The JSON is produced by `wa registration`
// (`/reg confirm`) and keeps the private keys, so it must be handled like a
// password.
func ParseRegistrationSession(data []byte) (*store.Device, error) {
	var file registrationSessionFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("registration session: %w", err)
	}

	phone := sessionDigits(file.PhoneNumber)
	if len(phone) < 6 || len(phone) > 15 {
		return nil, fmt.Errorf("registration session: invalid phone number %q", file.PhoneNumber)
	}
	if os := strings.ToLower(strings.TrimSpace(file.Device.OS)); os != "" && os != "ios" {
		return nil, fmt.Errorf("registration session: %s sessions are not supported yet; only iOS", os)
	}
	if file.RegistrationID == 0 {
		return nil, errors.New("registration session: missing registrationId")
	}
	if !file.Registered {
		return nil, errors.New("registration session: not registered yet; run /reg confirm with the code first")
	}

	noisePriv, err := decodeSessionKey("noiseKeyPair.private", file.NoiseKeyPair.Private)
	if err != nil {
		return nil, err
	}
	identityPriv, err := decodeSessionKey("identityKeyPair.private", file.IdentityKeyPair.Private)
	if err != nil {
		return nil, err
	}
	signedPreKeyPriv, err := decodeSessionKey("signedPreKey.private", file.SignedPreKey.Private)
	if err != nil {
		return nil, err
	}
	signature, err := decodeSessionSignature(file.SignedPreKey.Signature)
	if err != nil {
		return nil, err
	}

	identityKey := keys.NewKeyPairFromPrivateKey(*identityPriv)
	signedPreKey := keys.NewKeyPairFromPrivateKey(*signedPreKeyPriv)
	// The signature covers the DH-prefixed public key, exactly like the native
	// client signs it. A mismatched pair means the file is corrupt or mixed up.
	message := make([]byte, 33)
	message[0] = 0x05
	copy(message[1:], signedPreKey.Pub[:])
	if !ecc.VerifySignature(ecc.NewDjbECPublicKey(*identityKey.Pub), message, signature) {
		return nil, errors.New("registration session: signed pre-key signature does not match the identity key")
	}

	jid := types.NewJID(phone, types.DefaultUserServer)
	device := &store.Device{
		ID:             &jid,
		RegistrationID: file.RegistrationID,
		NoiseKey:       keys.NewKeyPairFromPrivateKey(*noisePriv),
		IdentityKey:    identityKey,
		SignedPreKey: &keys.PreKey{
			KeyPair:   *signedPreKey,
			KeyID:     file.SignedPreKey.ID,
			Signature: &signature,
		},
		AdvSecretKey: random.Bytes(32),
		// Primary devices usually never receive an ADVSignedDeviceIdentity; the
		// server only sends it to linked companions. Keep the field non-nil
		// because the store schema requires it.
		Account: emptyDeviceIdentity(),
		// The platform string is the only per-device trace the login payload can
		// read, so it also encodes Business (UserAgent.platform 12 instead of 1).
		Platform: sessionPlatform(file.Device.Business),
	}
	if strings.TrimSpace(file.AdvIdentity) != "" {
		raw, err := base64.StdEncoding.DecodeString(file.AdvIdentity)
		if err != nil {
			return nil, fmt.Errorf("registration session: advIdentity: %w", err)
		}
		var account waAdv.ADVSignedDeviceIdentity
		if err := proto.Unmarshal(raw, &account); err != nil {
			return nil, fmt.Errorf("registration session: advIdentity: %w", err)
		}
		device.Account = &account
	}
	if name := strings.Join(strings.Fields(file.Name), " "); name != "" {
		if len(name) > 25 {
			name = strings.TrimSpace(name[:25])
		}
		device.PushName = name
	}
	return device, nil
}

func sessionPlatform(business bool) string {
	if business {
		return "ios_business"
	}
	return "ios"
}

func sessionDigits(value string) string {
	var out strings.Builder
	for _, char := range value {
		if char >= '0' && char <= '9' {
			out.WriteRune(char)
		}
	}
	return out.String()
}

func decodeSessionKey(label, value string) (*[32]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("registration session: %s: %w", label, err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("registration session: %s must be 32 bytes, got %d", label, len(raw))
	}
	var out [32]byte
	copy(out[:], raw)
	return &out, nil
}

func decodeSessionSignature(value string) ([64]byte, error) {
	var out [64]byte
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return out, fmt.Errorf("registration session: signedPreKey.signature: %w", err)
	}
	if len(raw) != 64 {
		return out, fmt.Errorf("registration session: signedPreKey.signature must be 64 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// ErrStoreHasOtherDevice means the database already holds a different device.
// One instance owns one database, so importing a second session is refused.
var ErrStoreHasOtherDevice = errors.New("registration session: store already has a different device")

// ImportRegistrationSession writes the device from a whalibmob session file into
// the whatsmeow store, so Client.Connect can log in as that primary device. It
// refuses to touch a database that already has a device: one instance, one
// session.
func ImportRegistrationSession(ctx context.Context, container *sqlstore.Container, path string) (*store.Device, error) {
	device, imported, err := EnsureRegistrationSession(ctx, container, path)
	if err != nil {
		return nil, err
	}
	if !imported {
		return nil, fmt.Errorf("registration session: %s is already in the store", device.ID)
	}
	return device, nil
}

// EnsureRegistrationSession is the idempotent variant: a store that already
// holds the same device is success (imported=false), which makes retries after
// a lost response safe.
func EnsureRegistrationSession(ctx context.Context, container *sqlstore.Container, path string) (*store.Device, bool, error) {
	if container == nil {
		return nil, false, errors.New("registration session: nil store container")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("registration session: %w", err)
	}
	device, err := ParseRegistrationSession(data)
	if err != nil {
		return nil, false, err
	}

	existing, err := container.GetAllDevices(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("registration session: reading store: %w", err)
	}
	if len(existing) > 0 {
		first := existing[0]
		if first.ID != nil && first.ID.User == device.ID.User {
			return first, false, nil
		}
		return nil, false, fmt.Errorf("%w: %v", ErrStoreHasOtherDevice, first.ID)
	}

	if err := container.PutDevice(ctx, device); err != nil {
		return nil, false, fmt.Errorf("registration session: saving device: %w", err)
	}
	return device, true, nil
}
