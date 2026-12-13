package whatsmeow

import (
	"crypto/rand"
	"encoding/binary"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waCompanionReg"
	"go.mau.fi/whatsmeow/proto/waWa6"
	"go.mau.fi/whatsmeow/store"
)

// mobileClientPayload builds the ClientPayload a primary (registered) phone
// sends. It differs from the companion payload: no WebInfo, passive/pull off,
// and a full UserAgent with the device identity.
func (cli *Client) mobileClientPayload() *waWa6.ClientPayload {
	payload := proto.Clone(store.BaseClientPayload).(*waWa6.ClientPayload)
	payload.WebInfo = nil
	payload.Passive = proto.Bool(false)
	payload.Oc = proto.Bool(false)
	if payload.SessionID == nil {
		var sessionID [4]byte
		_, _ = rand.Read(sessionID[:])
		payload.SessionID = proto.Int32(int32(binary.BigEndian.Uint32(sessionID[:]) & 0x7fffffff))
	}

	if cli.Store.ID != nil {
		payload.Username = proto.Uint64(cli.Store.ID.UserInt())
		payload.Device = proto.Uint32(uint32(cli.Store.ID.Device))
	}

	platform := store.DeviceProps.GetPlatformType()
	android := platform == waCompanionReg.DeviceProps_ANDROID_PHONE ||
		platform == waCompanionReg.DeviceProps_ANDROID_TABLET ||
		platform == waCompanionReg.DeviceProps_ANDROID_AMBIGUOUS
	// Business sessions announce UserAgent.platform 12 (iOS) / 10 (Android);
	// the store platform string is what the imported session carries.
	business := cli.Store != nil && strings.HasSuffix(cli.Store.Platform, "_business")

	ua := payload.UserAgent
	if ua == nil {
		ua = &waWa6.ClientPayload_UserAgent{}
		payload.UserAgent = ua
	}
	switch {
	case android && business:
		ua.Platform = waWa6.ClientPayload_UserAgent_SMB_ANDROID.Enum()
	case android:
		ua.Platform = waWa6.ClientPayload_UserAgent_ANDROID.Enum()
	case business:
		ua.Platform = waWa6.ClientPayload_UserAgent_SMB_IOS.Enum()
	default:
		ua.Platform = waWa6.ClientPayload_UserAgent_IOS.Enum()
	}

	model := cli.MobileDeviceModel
	manufacturer := cli.MobileManufacturer
	osVersion := cli.MobileOSVersion
	osBuild := cli.MobileOSBuild
	if android {
		if model == "" {
			model = "Samsung Galaxy S24 Ultra"
		}
		if manufacturer == "" {
			manufacturer = "Samsung"
		}
		if osVersion == "" {
			osVersion = "14"
		}
		if osBuild == "" {
			osBuild = "UP1A.231005.007"
		}
	} else {
		if model == "" {
			model = "iPhone 15 Pro"
		}
		if manufacturer == "" {
			manufacturer = "Apple"
		}
		if osVersion == "" {
			osVersion = "17.4.1"
		}
		if osBuild == "" {
			osBuild = "21E236"
		}
	}
	ua.Manufacturer = proto.String(manufacturer)
	ua.Device = proto.String(model)
	ua.OsVersion = proto.String(osVersion)
	ua.OsBuildNumber = proto.String(osBuild)
	ua.PhoneID = proto.String(registrationFDID(cli.Store))
	ua.DeviceExpID = proto.String(base64URLNoPad(registrationDerived(cli.Store, "deviceId", 16)))

	if cli.Store.ID != nil {
		cc, _ := parseRegistrationPhone(cli.Store.ID.User)
		meta := getRegistrationCountryMeta(cc)
		ua.Mcc = proto.String(meta.mcc)
		ua.Mnc = proto.String(meta.mnc)
		ua.LocaleLanguageIso6391 = proto.String(meta.language)
		ua.LocaleCountryIso31661Alpha2 = proto.String(meta.country)
	}

	if version := mobileAppVersion(); version != nil {
		ua.AppVersion = version
	}
	if payload.Lc == nil {
		payload.Lc = proto.Int32(1)
	}
	if payload.DnsSource == nil {
		payload.DnsSource = &waWa6.ClientPayload_DNSSource{
			DnsMethod: waWa6.ClientPayload_DNSSource_SYSTEM.Enum(),
			AppCached: proto.Bool(false),
		}
	}
	if payload.ConnectionSequenceInfo == nil {
		payload.ConnectionSequenceInfo = proto.Int32(5)
	}
	if payload.TrafficAnonymization == nil {
		payload.TrafficAnonymization = waWa6.ClientPayload_OFF.Enum()
	}
	if payload.PaaLink == nil {
		payload.PaaLink = proto.Bool(false)
	}
	ua.DeviceType = waWa6.ClientPayload_UserAgent_PHONE.Enum()
	ua.DeviceModelType = proto.String("2")
	return payload
}

func mobileAppVersion() *waWa6.ClientPayload_UserAgent_AppVersion {
	if configured := store.DeviceProps.GetVersion(); configured != nil &&
		(configured.GetPrimary() != 0 || configured.GetSecondary() != 0 || configured.GetTertiary() != 0) {
		return &waWa6.ClientPayload_UserAgent_AppVersion{
			Primary:   proto.Uint32(configured.GetPrimary()),
			Secondary: proto.Uint32(configured.GetSecondary()),
			Tertiary:  proto.Uint32(configured.GetTertiary()),
		}
	}
	parts := strings.Split(registrationVersion, ".")
	if len(parts) < 3 {
		return nil
	}
	primary, _ := strconv.ParseUint(parts[0], 10, 32)
	secondary, _ := strconv.ParseUint(parts[1], 10, 32)
	tertiary, _ := strconv.ParseUint(parts[2], 10, 32)
	return &waWa6.ClientPayload_UserAgent_AppVersion{
		Primary:   proto.Uint32(uint32(primary)),
		Secondary: proto.Uint32(uint32(secondary)),
		Tertiary:  proto.Uint32(uint32(tertiary)),
	}
}
