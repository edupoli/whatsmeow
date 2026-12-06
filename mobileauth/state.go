package mobileauth

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/util/keys"
)

// State is one registration attempt's identity and device. It is the unit that
// must survive between /exist, /code, /register and /consent, and across a pod
// restart. It mirrors whalibmob's Store.js fields.
type State struct {
	CountryCode    string
	NationalNumber string

	Platform     string
	Version      string
	OSVersion    string
	Model        string
	Manufacturer string

	LocaleLanguage string
	LocaleCountry  string
	SIMMCC         string
	SIMMNC         string

	NoisePrivate          [32]byte
	IdentityPrivate       [32]byte
	SignedPreKeyPrivate   [32]byte
	SignedPreKeySignature [64]byte
	SignedPreKeyID        uint32
	RegistrationID        uint32

	DeviceID        [16]byte
	IdentityID      [16]byte
	AccessSessionID [16]byte

	PhoneID       string
	AdvertisingID string
	BackupToken   [20]byte
	AdvSecretKey  [32]byte
}

// NewState builds a fresh attempt with the reference's key/ID generation.
func NewState(cc, national string, profile Profile) (*State, error) {
	cc = digitsOnly(cc)
	national = digitsOnly(national)
	national = strings.TrimLeft(national, "0")
	if cc == "" || national == "" {
		return nil, fmt.Errorf("mobileauth: invalid country code or national number")
	}

	if profile.OS == "" {
		profile = DefaultProfile()
	}
	if profile.Version == "" {
		profile.Version = DefaultVersion
	}
	if profile.OSVersion == "" {
		profile.OSVersion = DefaultOSVersion
	}
	if profile.Model == "" {
		profile.Model = DefaultModel
	}
	if profile.Manufacturer == "" {
		profile.Manufacturer = DefaultManufacturer
	}

	lg, lc, mcc, mnc := resolveLocale(cc)
	noise := keys.NewKeyPair()
	identity := keys.NewKeyPair()

	var preKeyRaw [3]byte
	if _, err := rand.Read(preKeyRaw[:]); err != nil {
		return nil, err
	}
	signedPreKeyID := uint32(preKeyRaw[0])<<16 | uint32(preKeyRaw[1])<<8 | uint32(preKeyRaw[2])
	if signedPreKeyID == 0 {
		signedPreKeyID = 1
	}
	signedPreKey := identity.CreateSignedPreKey(signedPreKeyID)

	var regRaw [2]byte
	if _, err := rand.Read(regRaw[:]); err != nil {
		return nil, err
	}
	registrationID := uint32(binary.BigEndian.Uint16(regRaw[:])&0x3fff) + 1

	deviceUUID := uuid.New()
	phoneID := strings.ToLower(uuid.NewString())
	advertisingID := uuid.NewString()

	var identityID [16]byte
	var accessSessionID [16]byte
	var backupToken [20]byte
	var advSecretKey [32]byte
	for _, buf := range [][]byte{identityID[:], accessSessionID[:], backupToken[:], advSecretKey[:]} {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
	}

	s := &State{
		CountryCode:           cc,
		NationalNumber:        national,
		Platform:              profile.OS,
		Version:               profile.Version,
		OSVersion:             profile.OSVersion,
		Model:                 profile.Model,
		Manufacturer:          profile.Manufacturer,
		LocaleLanguage:        lg,
		LocaleCountry:         lc,
		SIMMCC:                mcc,
		SIMMNC:                mnc,
		NoisePrivate:          *noise.Priv,
		IdentityPrivate:       *identity.Priv,
		SignedPreKeyPrivate:   *signedPreKey.Priv,
		SignedPreKeySignature: *signedPreKey.Signature,
		SignedPreKeyID:        signedPreKeyID,
		RegistrationID:        registrationID,
		DeviceID:              [16]byte(deviceUUID),
		IdentityID:            identityID,
		AccessSessionID:       accessSessionID,
		PhoneID:               phoneID,
		AdvertisingID:         advertisingID,
		BackupToken:           backupToken,
		AdvSecretKey:          advSecretKey,
	}
	return s, nil
}

func digitsOnly(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
