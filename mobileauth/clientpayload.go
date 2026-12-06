package mobileauth

import (
	"crypto/rand"
	"encoding/binary"
	"strconv"
	"strings"

	"go.mau.fi/whatsmeow/proto/waWa6"
)

// BuildClientPayload returns the mobile primary-device ClientPayload announced
// in the Noise handshake (whalibmob noise.js).
func BuildClientPayload(state *State, reconnect bool, connectAttempt int, lc int32, behindProxy bool) *waWa6.ClientPayload {
	device := state.Device
	mcc, mnc, lg, lcCountry := state.meta()
	version := parseVersionParts(state.Version)

	pushName := ""
	if state.Registered && state.PushName != "" && state.PushName != "User" {
		pushName = state.PushName
	}

	username := phoneUint64(state.PhoneNumber)
	sessionID := randomSessionID()
	platform := platformEnum(device)
	appVersion := &waWa6.ClientPayload_UserAgent_AppVersion{
		Primary:   protoUint32(version[0]),
		Secondary: protoUint32(version[1]),
		Tertiary:  protoUint32(version[2]),
	}
	if version[3] > 0 {
		appVersion.Quaternary = protoUint32(version[3])
	}

	expID := strings.ToLower(b64NoPad(state.DeviceID))
	model := strings.ReplaceAll(device.Model, "_", " ")

	userAgent := &waWa6.ClientPayload_UserAgent{
		Platform:                    platform.Enum(),
		AppVersion:                  appVersion,
		Mcc:                         stringPtr(mcc),
		Mnc:                         stringPtr(mnc),
		OsVersion:                   stringPtr(device.OSVersion),
		Manufacturer:                stringPtr(device.Manufacturer),
		Device:                      stringPtr(model),
		OsBuildNumber:               stringPtr(device.OSBuildNumber),
		PhoneID:                     stringPtr(strings.ToUpper(state.FDID)),
		ReleaseChannel:              waWa6.ClientPayload_UserAgent_RELEASE.Enum(),
		LocaleLanguageIso6391:       stringPtr(lg),
		LocaleCountryIso31661Alpha2: stringPtr(lcCountry),
		DeviceExpID:                 stringPtr(expID),
		DeviceType:                  waWa6.ClientPayload_UserAgent_PHONE.Enum(),
	}
	if device.Board != "" {
		userAgent.DeviceBoard = stringPtr(device.Board)
	}
	if device.ModelID != "" {
		userAgent.DeviceModelType = stringPtr(device.ModelID)
	}

	dnsMethod := waWa6.ClientPayload_DNSSource_SYSTEM
	if behindProxy {
		dnsMethod = waWa6.ClientPayload_DNSSource_SOCKS_PROXY
	}

	payload := &waWa6.ClientPayload{
		Username:               protoUint64(username),
		Passive:                boolPtr(false),
		UserAgent:              userAgent,
		ShortConnect:           boolPtr(reconnect),
		ConnectType:            waWa6.ClientPayload_WIFI_UNKNOWN.Enum(),
		ConnectReason:          waWa6.ClientPayload_USER_ACTIVATED.Enum(),
		DnsSource:              &waWa6.ClientPayload_DNSSource{DnsMethod: dnsMethod.Enum(), AppCached: boolPtr(false)},
		ConnectAttemptCount:    protoUint32(uint32(connectAttempt)),
		Device:                 protoUint32(0),
		Oc:                     boolPtr(false),
		Lc:                     &lc,
		YearClass:              protoInt32(int32(yearClassFromRAM(device.RAM))),
		MemClass:               protoInt32(int32(memClassFromRAM(device.RAM))),
		TrafficAnonymization:   waWa6.ClientPayload_OFF.Enum(),
		ConnectionSequenceInfo: protoInt32(5),
		PaaLink:                boolPtr(false),
	}
	if pushName != "" {
		payload.PushName = &pushName
	}
	payload.SessionID = protoInt32(int32(sessionID))
	return payload
}

func platformEnum(device Device) waWa6.ClientPayload_UserAgent_Platform {
	android := strings.EqualFold(device.OS, "android")
	switch {
	case android && device.Business:
		return waWa6.ClientPayload_UserAgent_SMB_ANDROID
	case android:
		return waWa6.ClientPayload_UserAgent_ANDROID
	case device.Business:
		return waWa6.ClientPayload_UserAgent_SMB_IOS
	default:
		return waWa6.ClientPayload_UserAgent_IOS
	}
}

func parseVersionParts(version string) [4]uint32 {
	var out [4]uint32
	for i, part := range strings.Split(version, ".") {
		if i >= len(out) {
			break
		}
		n, _ := strconv.ParseUint(part, 10, 32)
		out[i] = uint32(n)
	}
	return out
}

func phoneUint64(phone string) uint64 {
	if digits := digitsOnly(phone); digits != "" {
		if n, err := strconv.ParseUint(digits, 10, 64); err == nil {
			return n
		}
	}
	return 0
}

func randomSessionID() uint32 {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 1
	}
	return binary.BigEndian.Uint32(raw[:]) & 0x7fffffff
}

func yearClassFromRAM(ram string) int {
	bytes := 0.0
	if ram != "" {
		if n, err := strconv.ParseFloat(ram, 64); err == nil {
			bytes = n * 1073741824
		}
	}
	switch {
	case !(bytes > 0):
		return 2015
	case bytes <= 805306368:
		return 2010
	case bytes <= 1073741824:
		return 2012
	case bytes <= 2147483648:
		return 2013
	case bytes <= 3221225472:
		return 2014
	case bytes <= 5368709120:
		return 2015
	default:
		return 2016
	}
}

func memClassFromRAM(ram string) int {
	g := 0.0
	if ram != "" {
		g, _ = strconv.ParseFloat(ram, 64)
	}
	switch {
	case !(g > 0):
		return 256
	case g < 1:
		return 48
	case g < 2:
		return 96
	case g < 3:
		return 128
	case g < 4:
		return 192
	default:
		return 256
	}
}

func protoUint32(v uint32) *uint32 { return &v }
func protoInt32(v int32) *int32    { return &v }
func protoUint64(v uint64) *uint64 { return &v }
func stringPtr(v string) *string   { return &v }
