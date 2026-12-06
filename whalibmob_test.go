package whatsmeow

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/keys"
)

func b64(value []byte) string { return base64.StdEncoding.EncodeToString(value) }

func TestApplyWhalibmobStore(t *testing.T) {
	noise := keys.NewKeyPair()
	identity := keys.NewKeyPair()
	preKey := identity.CreateSignedPreKey(77)
	deviceID := make([]byte, 16)
	identityID := make([]byte, 16)
	accessID := make([]byte, 16)
	backup := make([]byte, 20)
	for i := range deviceID {
		deviceID[i] = byte(i + 1)
		identityID[i] = byte(i + 11)
		accessID[i] = byte(i + 21)
	}
	for i := range backup {
		backup[i] = byte(i + 31)
	}

	prefixed := func(pub *[32]byte) string {
		return b64(append([]byte{0x05}, pub[:]...))
	}
	raw := map[string]any{
		"phoneNumber": "554188673344",
		"noiseKeyPair": map[string]any{
			"private": b64(noise.Priv[:]), "public": prefixed(noise.Pub),
		},
		"identityKeyPair": map[string]any{
			"private": b64(identity.Priv[:]), "public": prefixed(identity.Pub),
		},
		"signedPreKey": map[string]any{
			"id": 77, "private": b64(preKey.Priv[:]),
			"public": prefixed(preKey.Pub), "signature": b64(preKey.Signature[:]),
		},
		"registrationId":  1234,
		"fdid":            "8a7b6c5d-1234-4abc-9def-0123456789ab",
		"deviceId":        b64(deviceID),
		"identityId":      b64(identityID),
		"advertisingId":   "11111111-2222-3333-4444-555555555555",
		"backupToken":     b64(backup),
		"accessSessionId": b64(accessID),
		"version":         "2.26.47.74",
		"device": map[string]any{
			"os": "ios", "model": "iPhone 15 Pro", "manufacturer": "Apple",
			"osVersion": "17.4.1", "osBuildNumber": "21E236", "modelId": "iPhone16,1",
			"deviceModelType": 2,
		},
		"registered": true,
		"name":       "User",
	}
	payload, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}

	jid := types.NewJID("554188673344", types.DefaultUserServer)
	device := &store.Device{}
	state, err := ApplyWhalibmobStore(device, payload, jid)
	if err != nil {
		t.Fatal(err)
	}

	if device.ID == nil || *device.ID != jid {
		t.Fatalf("jid = %v", device.ID)
	}
	if device.RegistrationID != 1234 {
		t.Fatalf("registration id = %d", device.RegistrationID)
	}
	if device.SignedPreKey.KeyID != 77 || device.SignedPreKey.Signature == nil {
		t.Fatalf("signed pre-key = %+v", device.SignedPreKey)
	}
	if *device.SignedPreKey.Signature != *preKey.Signature {
		t.Fatal("assinatura do pre-key mudou")
	}
	if string(device.NoiseKey.Pub[:]) != string(noise.Pub[:]) {
		t.Fatal("noise public key mudou")
	}
	if device.Platform != "ios" || device.PushName != "User" || !device.Initialized {
		t.Fatalf("device = %+v", device)
	}
	if state.FDID != raw["fdid"] || state.Version != "2.26.47.74" {
		t.Fatalf("state = %+v", state)
	}
	if len(state.DeviceID) != 16 || len(state.AccessSessionID) != 16 {
		t.Fatal("ids de instalação não foram preservados")
	}
}

func TestApplyWhalibmobStoreRejectsBadKeys(t *testing.T) {
	payload := []byte(`{"phoneNumber":"554188673344","noiseKeyPair":{"private":"bad","public":"bad"}}`)
	if _, err := ApplyWhalibmobStore(&store.Device{}, payload, types.NewJID("554188673344", types.DefaultUserServer)); err == nil {
		t.Fatal("chave inválida deveria falhar")
	}
}
