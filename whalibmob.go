package whatsmeow

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/mobileauth"
	"go.mau.fi/whatsmeow/proto/waAdv"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/keys"
)

// WhalibmobStore is the subset of whalibmob's Store.js JSON needed to connect
// as the account's primary device. The microservice registration returns it
// verbatim; nothing here re-implements registration.
type WhalibmobStore struct {
	PhoneNumber     string             `json:"phoneNumber"`
	NoiseKeyPair    WhalibmobKeyPair   `json:"noiseKeyPair"`
	IdentityKeyPair WhalibmobKeyPair   `json:"identityKeyPair"`
	SignedPreKey    WhalibmobSignedKey `json:"signedPreKey"`
	RegistrationID  uint32             `json:"registrationId"`
	FDID            string             `json:"fdid"`
	DeviceID        string             `json:"deviceId"`
	IdentityID      string             `json:"identityId"`
	AdvertisingID   string             `json:"advertisingId"`
	BackupToken     string             `json:"backupToken"`
	AccessSessionID string             `json:"accessSessionId"`
	Version         string             `json:"version"`
	Device          WhalibmobDevice    `json:"device"`
	Registered      bool               `json:"registered"`
	CodePending     bool               `json:"codePending"`
	CodeMethod      string             `json:"codeMethod"`
	Name            string             `json:"name"`
	PendingPushName string             `json:"pendingPushName"`
	AdvIdentity     string             `json:"advIdentity"`
}

type WhalibmobKeyPair struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

type WhalibmobSignedKey struct {
	ID        uint32 `json:"id"`
	Private   string `json:"private"`
	Public    string `json:"public"`
	Signature string `json:"signature"`
}

type WhalibmobDevice struct {
	OS                 string          `json:"os"`
	Business           bool            `json:"business"`
	Model              string          `json:"model"`
	Manufacturer       string          `json:"manufacturer"`
	OSVersion          string          `json:"osVersion"`
	OSBuildNumber      string          `json:"osBuildNumber"`
	OSBuildIncremental string          `json:"osBuildIncremental"`
	ModelID            string          `json:"modelId"`
	DeviceModelType    int             `json:"deviceModelType"`
	RAM                string          `json:"ram"`
	FirstAPILevel      json.RawMessage `json:"firstApiLevel"`
	Board              string          `json:"board"`
}

// ApplyWhalibmobStore converts whalibmob's registration JSON into a whatsmeow
// device (so Store.Save writes the normal whatsmeow_device row) and returns the
// state used to build the primary ClientPayload.
func ApplyWhalibmobStore(device *store.Device, raw json.RawMessage, jid types.JID) (*mobileauth.State, error) {
	var ws WhalibmobStore
	if err := json.Unmarshal(raw, &ws); err != nil {
		return nil, fmt.Errorf("mobileauth: invalid whalibmob store: %w", err)
	}
	if ws.PhoneNumber == "" {
		return nil, fmt.Errorf("mobileauth: whalibmob store has no phone number")
	}

	noisePub, noisePriv, err := decodeWhalibmobKeyPair(ws.NoiseKeyPair)
	if err != nil {
		return nil, fmt.Errorf("noise keypair: %w", err)
	}
	identityPub, identityPriv, err := decodeWhalibmobKeyPair(ws.IdentityKeyPair)
	if err != nil {
		return nil, fmt.Errorf("identity keypair: %w", err)
	}
	preKeyPub, preKeyPriv, err := decodeWhalibmobKeyPair(WhalibmobKeyPair{
		Private: ws.SignedPreKey.Private, Public: ws.SignedPreKey.Public,
	})
	if err != nil {
		return nil, fmt.Errorf("signed pre-key: %w", err)
	}
	signature, err := decodeBase64Exact(ws.SignedPreKey.Signature, 64)
	if err != nil {
		return nil, fmt.Errorf("signed pre-key signature: %w", err)
	}

	var noisePrivArr, identityPrivArr, preKeyPrivArr [32]byte
	copy(noisePrivArr[:], noisePriv)
	copy(identityPrivArr[:], identityPriv)
	copy(preKeyPrivArr[:], preKeyPriv)
	var sigArr [64]byte
	copy(sigArr[:], signature)

	deviceID, err := decodeOptionalExact(ws.DeviceID, 16)
	if err != nil {
		return nil, fmt.Errorf("deviceId: %w", err)
	}
	identityID, err := decodeOptionalExact(ws.IdentityID, 16)
	if err != nil {
		return nil, fmt.Errorf("identityId: %w", err)
	}
	accessSessionID, err := decodeOptionalExact(ws.AccessSessionID, 16)
	if err != nil {
		return nil, fmt.Errorf("accessSessionId: %w", err)
	}
	backupToken, err := decodeOptionalExact(ws.BackupToken, 20)
	if err != nil {
		return nil, fmt.Errorf("backupToken: %w", err)
	}

	version := ws.Version
	if version == "" {
		version = mobileauth.DefaultVersion
	}
	deviceProfile := mobileauth.Device{
		OS:                 ws.Device.OS,
		Business:           ws.Device.Business,
		Model:              ws.Device.Model,
		Manufacturer:       ws.Device.Manufacturer,
		OSVersion:          ws.Device.OSVersion,
		OSBuildNumber:      ws.Device.OSBuildNumber,
		OSBuildIncremental: ws.Device.OSBuildIncremental,
		ModelID:            ws.Device.ModelID,
		DeviceModelType:    ws.Device.DeviceModelType,
		RAM:                ws.Device.RAM,
		FirstAPILevel:      parseAPILevel(ws.Device.FirstAPILevel),
		Board:              ws.Device.Board,
	}
	if deviceProfile.OS == "" {
		deviceProfile.OS = "ios"
	}

	pushName := ws.PendingPushName
	if pushName == "" {
		pushName = ws.Name
	}

	state := &mobileauth.State{
		PhoneNumber:           digitsOnly(ws.PhoneNumber),
		Device:                deviceProfile,
		Version:               version,
		NoisePrivate:          noisePriv,
		NoisePublic:           noisePub,
		IdentityPrivate:       identityPriv,
		IdentityPublic:        identityPub,
		SignedPreKeyID:        ws.SignedPreKey.ID,
		SignedPreKeyPrivate:   preKeyPriv,
		SignedPreKeyPublic:    preKeyPub,
		SignedPreKeySignature: signature,
		RegistrationID:        ws.RegistrationID,
		FDID:                  ws.FDID,
		DeviceID:              deviceID,
		IdentityID:            identityID,
		AdvertisingID:         ws.AdvertisingID,
		BackupToken:           backupToken,
		AccessSessionID:       accessSessionID,
		CodeMethod:            ws.CodeMethod,
		CodePending:           ws.CodePending,
		PushName:              pushName,
		Registered:            ws.Registered,
	}

	device.ID = &jid
	device.NoiseKey = keys.NewKeyPairFromPrivateKey(noisePrivArr)
	device.IdentityKey = keys.NewKeyPairFromPrivateKey(identityPrivArr)
	device.SignedPreKey = &keys.PreKey{
		KeyPair:   *keys.NewKeyPairFromPrivateKey(preKeyPrivArr),
		KeyID:     ws.SignedPreKey.ID,
		Signature: &sigArr,
	}
	device.RegistrationID = ws.RegistrationID
	device.Platform = deviceProfile.OS
	device.PushName = pushName
	device.Initialized = true

	if ws.AdvIdentity != "" {
		accountBytes, err := base64.StdEncoding.DecodeString(ws.AdvIdentity)
		if err != nil {
			return nil, fmt.Errorf("advIdentity: %w", err)
		}
		var account waAdv.ADVSignedDeviceIdentity
		if err := proto.Unmarshal(accountBytes, &account); err != nil {
			return nil, fmt.Errorf("advIdentity protobuf: %w", err)
		}
		device.Account = &account
	}

	return state, nil
}

// decodeWhalibmobKeyPair decodes a Store.js keypair. The public key carries the
// Signal 0x05 prefix; whatsmeow stores the bare 32-byte form.
func decodeWhalibmobKeyPair(pair WhalibmobKeyPair) (pub, priv []byte, err error) {
	priv, err = decodeBase64Exact(pair.Private, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("private: %w", err)
	}
	pub, err = base64.StdEncoding.DecodeString(pair.Public)
	if err != nil {
		return nil, nil, fmt.Errorf("public: %w", err)
	}
	if len(pub) == 33 && pub[0] == 0x05 {
		pub = pub[1:]
	}
	if len(pub) != 32 {
		return nil, nil, fmt.Errorf("public key is %d bytes (expected 32 or 33 with 0x05)", len(pub))
	}
	return pub, priv, nil
}

func decodeBase64Exact(value string, length int) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if len(raw) != length {
		return nil, fmt.Errorf("%d bytes (expected %d)", len(raw), length)
	}
	return raw, nil
}

func decodeOptionalExact(value string, length int) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	return decodeBase64Exact(value, length)
}

func parseAPILevel(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var number int
	if err := json.Unmarshal(raw, &number); err == nil {
		return number
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if parsed, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
			return parsed
		}
	}
	return 0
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
