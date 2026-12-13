package whatsmeow

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/util/keys"
)

// PendingRegistration keeps the device keys used to request a code, so a
// process that restarts between RequestSmsCode and VerifyCode can continue with
// the same registration. Without it the store cannot be written yet (WhatsApp
// only gives the JID after VerifyCode).
type PendingRegistration struct {
	PhoneNumber    string     `json:"phone_number"`
	Method         CodeMethod `json:"method"`
	Name           string     `json:"name,omitempty"`
	RegistrationID uint32     `json:"registration_id"`

	NoiseKeyPublic  string `json:"noise_key_public"`
	NoiseKeyPrivate string `json:"noise_key_private"`

	IdentityKeyPublic  string `json:"identity_key_public"`
	IdentityKeyPrivate string `json:"identity_key_private"`

	SignedPreKeyID        uint32 `json:"signed_pre_key_id"`
	SignedPreKeyPublic    string `json:"signed_pre_key_public"`
	SignedPreKeyPrivate   string `json:"signed_pre_key_private"`
	SignedPreKeySignature string `json:"signed_pre_key_signature"`

	AdvSecretKey string `json:"adv_secret_key"`
}

func encodeKey(value *[32]byte) string {
	if value == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(value[:])
}

func decodeKey(value string) (*[32]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	var key [32]byte
	copy(key[:], raw)
	return &key, nil
}

// NewPendingRegistration snapshots the keys of a device that is not registered
// yet.
func NewPendingRegistration(device *store.Device, phoneNumber string, method CodeMethod, name string) *PendingRegistration {
	state := &PendingRegistration{
		PhoneNumber:    phoneNumber,
		Method:         method,
		Name:           name,
		RegistrationID: device.RegistrationID,
		AdvSecretKey:   base64.StdEncoding.EncodeToString(device.AdvSecretKey),
	}
	if device.NoiseKey != nil {
		state.NoiseKeyPublic = encodeKey(device.NoiseKey.Pub)
		state.NoiseKeyPrivate = encodeKey(device.NoiseKey.Priv)
	}
	if device.IdentityKey != nil {
		state.IdentityKeyPublic = encodeKey(device.IdentityKey.Pub)
		state.IdentityKeyPrivate = encodeKey(device.IdentityKey.Priv)
	}
	if device.SignedPreKey != nil {
		state.SignedPreKeyID = device.SignedPreKey.KeyID
		state.SignedPreKeyPublic = encodeKey(device.SignedPreKey.Pub)
		state.SignedPreKeyPrivate = encodeKey(device.SignedPreKey.Priv)
		if device.SignedPreKey.Signature != nil {
			state.SignedPreKeySignature = base64.StdEncoding.EncodeToString(device.SignedPreKey.Signature[:])
		}
	}
	return state
}

// Apply restores the snapshot into device. The caller must do it before
// calling RequestSmsCode/VerifyCode on a process that restarted.
func (state *PendingRegistration) Apply(device *store.Device) error {
	if state == nil || device == nil {
		return errors.New("registration state: nil state or device")
	}
	noisePrivate, err := decodeKey(state.NoiseKeyPrivate)
	if err != nil {
		return fmt.Errorf("registration state: noise key: %w", err)
	}
	identityPrivate, err := decodeKey(state.IdentityKeyPrivate)
	if err != nil {
		return fmt.Errorf("registration state: identity key: %w", err)
	}
	signedPreKeyPrivate, err := decodeKey(state.SignedPreKeyPrivate)
	if err != nil {
		return fmt.Errorf("registration state: signed pre-key: %w", err)
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(state.SignedPreKeySignature)
	if err != nil || len(signatureBytes) != 64 {
		return errors.New("registration state: invalid signed pre-key signature")
	}
	var signature [64]byte
	copy(signature[:], signatureBytes)

	device.NoiseKey = keys.NewKeyPairFromPrivateKey(*noisePrivate)
	device.IdentityKey = keys.NewKeyPairFromPrivateKey(*identityPrivate)
	device.SignedPreKey = &keys.PreKey{
		KeyPair:   *keys.NewKeyPairFromPrivateKey(*signedPreKeyPrivate),
		KeyID:     state.SignedPreKeyID,
		Signature: &signature,
	}
	device.RegistrationID = state.RegistrationID
	if state.AdvSecretKey != "" {
		advSecret, err := base64.StdEncoding.DecodeString(state.AdvSecretKey)
		if err == nil {
			device.AdvSecretKey = advSecret
		}
	}
	if state.Name != "" {
		applyRegistrationName(device, state.Name)
	}
	return nil
}

// Save writes the state atomically with 0600 permissions.
func (state *PendingRegistration) Save(path string) error {
	if state == nil {
		return errors.New("registration state: nil state")
	}
	if path == "" {
		return errors.New("registration state: empty path")
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp := path + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

// LoadPendingRegistration returns nil, nil when the file does not exist.
func LoadPendingRegistration(path string) (*PendingRegistration, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state PendingRegistration
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func RemovePendingRegistration(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}
