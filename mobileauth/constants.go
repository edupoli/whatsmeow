// Package mobileauth implements the WhatsApp mobile primary-device
// authentication protocol, ported from the whalibmob reference (commit f328d7f).
package mobileauth

import "encoding/hex"

const (
	// DefaultVersion is the iOS client version the reference announces.
	DefaultVersion = "2.26.47.74"
	// DefaultOSVersion is the iPhone OS version announced in the User-Agent.
	DefaultOSVersion = "17.4.1"
	// DefaultOSBuild is the iOS build number.
	DefaultOSBuild = "21E236"
	// DefaultModel is the marketing model name in the User-Agent.
	DefaultModel = "iPhone 15 Pro"
	// DefaultModelID is the hardware identifier.
	DefaultModelID = "iPhone16,1"
	// DefaultManufacturer is the manufacturer in the User-Agent.
	DefaultManufacturer = "Apple"

	// AndroidDefaultVersion is the Android fallback the reference ships.
	AndroidDefaultVersion = "2.26.39.79"
	// AndroidDefaultOSVersion is the Android version of the default profile.
	AndroidDefaultOSVersion = "14"
	// AndroidDefaultOSBuild is the Android build of the default profile.
	AndroidDefaultOSBuild = "UP1A.231005.007"
	// AndroidDefaultModel is the default Android handset.
	AndroidDefaultModel = "Samsung Galaxy S24 Ultra"
	// AndroidDefaultModelID is its model id.
	AndroidDefaultModelID = "SM-S928B"
	// AndroidDefaultManufacturer is its manufacturer.
	AndroidDefaultManufacturer = "Samsung"
	// AndroidDefaultRAM is the usable RAM in GiB.
	AndroidDefaultRAM = "11.55"
	// AndroidDefaultFirstAPILevel is the SDK the phone shipped with.
	AndroidDefaultFirstAPILevel = 34

	// ReleaseChannel is the "rc" form field.
	ReleaseChannel = "0"
	// signalKeyType is the Signal DH key type byte.
	signalKeyType = 5
	// iosRegistrationSecret feeds the iOS registration token.
	iosRegistrationSecret = "0a1mLfGUIBVrMKF1RdvLI5lkRBvof6vn0fD2QRSM"
	// iosBusinessRegistrationSecret is the Business variant.
	iosBusinessRegistrationSecret = "USUDuDYDeQhY4RF2fCSp5m3F6kJ1M2J8wS7bbNA2"
)

// RegistrationEndpoint is the base URL of the mobile registration API.
const RegistrationEndpoint = "https://v.whatsapp.net/v2"

// registrationPublicKey is the server X25519 public key for the ENC envelope.
var registrationPublicKey = mustDecode32("8e8c0f74c3ebc5d7a6865c6c3c843856b06121cce8ea774d22fb6f122512302d")

// DefaultDevice is the reference's iOS profile.
func DefaultDevice() Device {
	return Device{
		OS:              "ios",
		Model:           DefaultModel,
		Manufacturer:    DefaultManufacturer,
		OSVersion:       DefaultOSVersion,
		OSBuildNumber:   DefaultOSBuild,
		ModelID:         DefaultModelID,
		DeviceModelType: 2,
	}
}

// AndroidDevice is the reference's default Android profile.
func AndroidDevice() Device {
	return Device{
		OS:              "android",
		Model:           AndroidDefaultModel,
		Manufacturer:    AndroidDefaultManufacturer,
		OSVersion:       AndroidDefaultOSVersion,
		OSBuildNumber:   AndroidDefaultOSBuild,
		ModelID:         AndroidDefaultModelID,
		DeviceModelType: 2,
		RAM:             AndroidDefaultRAM,
		FirstAPILevel:   AndroidDefaultFirstAPILevel,
	}
}

type countryMetaEntry struct {
	mcc string
	mnc string
	lg  string
	lc  string
}

// CountryMeta returns the operator and locale the reference derives from a
// calling code. Unknown codes fall back to a SIM-less 000/000 en/US.
func CountryMeta(cc string) (mcc, mnc, lg, lc string) {
	entry, ok := countryMeta[cc]
	if !ok {
		return "000", "000", "en", "US"
	}
	return entry.mcc, entry.mnc, entry.lg, entry.lc
}

func mustDecode32(s string) [32]byte {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		panic("mobileauth: invalid 32-byte public key")
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

// countryMeta is the reference CountryMeta table (cc -> mcc/mnc/lg/lc).
var countryMeta = map[string]countryMetaEntry{
	"1":   {mcc: "310", mnc: "410", lg: "en", lc: "US"},
	"7":   {mcc: "250", mnc: "01", lg: "ru", lc: "RU"},
	"20":  {mcc: "602", mnc: "01", lg: "ar", lc: "EG"},
	"27":  {mcc: "655", mnc: "10", lg: "en", lc: "ZA"},
	"30":  {mcc: "202", mnc: "01", lg: "el", lc: "GR"},
	"31":  {mcc: "204", mnc: "04", lg: "nl", lc: "NL"},
	"32":  {mcc: "206", mnc: "01", lg: "nl", lc: "BE"},
	"33":  {mcc: "208", mnc: "01", lg: "fr", lc: "FR"},
	"34":  {mcc: "214", mnc: "01", lg: "es", lc: "ES"},
	"36":  {mcc: "216", mnc: "01", lg: "hu", lc: "HU"},
	"39":  {mcc: "222", mnc: "01", lg: "it", lc: "IT"},
	"40":  {mcc: "226", mnc: "010", lg: "ro", lc: "RO"},
	"41":  {mcc: "228", mnc: "01", lg: "de", lc: "CH"},
	"43":  {mcc: "232", mnc: "01", lg: "de", lc: "AT"},
	"44":  {mcc: "234", mnc: "30", lg: "en", lc: "GB"},
	"45":  {mcc: "238", mnc: "01", lg: "da", lc: "DK"},
	"46":  {mcc: "240", mnc: "01", lg: "sv", lc: "SE"},
	"47":  {mcc: "242", mnc: "01", lg: "no", lc: "NO"},
	"48":  {mcc: "260", mnc: "01", lg: "pl", lc: "PL"},
	"49":  {mcc: "262", mnc: "01", lg: "de", lc: "DE"},
	"51":  {mcc: "716", mnc: "10", lg: "es", lc: "PE"},
	"52":  {mcc: "334", mnc: "020", lg: "es", lc: "MX"},
	"53":  {mcc: "368", mnc: "01", lg: "es", lc: "CU"},
	"54":  {mcc: "722", mnc: "310", lg: "es", lc: "AR"},
	"55":  {mcc: "724", mnc: "05", lg: "pt", lc: "BR"},
	"56":  {mcc: "730", mnc: "01", lg: "es", lc: "CL"},
	"57":  {mcc: "732", mnc: "101", lg: "es", lc: "CO"},
	"58":  {mcc: "734", mnc: "04", lg: "es", lc: "VE"},
	"60":  {mcc: "502", mnc: "12", lg: "ms", lc: "MY"},
	"61":  {mcc: "505", mnc: "01", lg: "en", lc: "AU"},
	"62":  {mcc: "510", mnc: "01", lg: "id", lc: "ID"},
	"63":  {mcc: "515", mnc: "01", lg: "en", lc: "PH"},
	"64":  {mcc: "530", mnc: "01", lg: "en", lc: "NZ"},
	"65":  {mcc: "525", mnc: "01", lg: "en", lc: "SG"},
	"66":  {mcc: "520", mnc: "01", lg: "th", lc: "TH"},
	"81":  {mcc: "440", mnc: "10", lg: "ja", lc: "JP"},
	"82":  {mcc: "450", mnc: "05", lg: "ko", lc: "KR"},
	"84":  {mcc: "452", mnc: "01", lg: "vi", lc: "VN"},
	"86":  {mcc: "460", mnc: "00", lg: "zh", lc: "CN"},
	"90":  {mcc: "286", mnc: "01", lg: "tr", lc: "TR"},
	"91":  {mcc: "404", mnc: "20", lg: "en", lc: "IN"},
	"92":  {mcc: "410", mnc: "01", lg: "ur", lc: "PK"},
	"93":  {mcc: "412", mnc: "01", lg: "fa", lc: "AF"},
	"94":  {mcc: "413", mnc: "02", lg: "si", lc: "LK"},
	"95":  {mcc: "414", mnc: "01", lg: "my", lc: "MM"},
	"98":  {mcc: "432", mnc: "11", lg: "fa", lc: "IR"},
	"211": {mcc: "659", mnc: "02", lg: "en", lc: "SS"},
	"212": {mcc: "604", mnc: "01", lg: "ar", lc: "MA"},
	"213": {mcc: "603", mnc: "01", lg: "ar", lc: "DZ"},
	"216": {mcc: "605", mnc: "02", lg: "ar", lc: "TN"},
	"218": {mcc: "606", mnc: "01", lg: "ar", lc: "LY"},
	"220": {mcc: "607", mnc: "01", lg: "en", lc: "GM"},
	"221": {mcc: "608", mnc: "01", lg: "fr", lc: "SN"},
	"222": {mcc: "609", mnc: "01", lg: "ar", lc: "MR"},
	"223": {mcc: "610", mnc: "01", lg: "fr", lc: "ML"},
	"224": {mcc: "611", mnc: "01", lg: "fr", lc: "GN"},
	"225": {mcc: "612", mnc: "02", lg: "fr", lc: "CI"},
	"226": {mcc: "613", mnc: "01", lg: "fr", lc: "BF"},
	"227": {mcc: "614", mnc: "01", lg: "fr", lc: "NE"},
	"228": {mcc: "615", mnc: "01", lg: "fr", lc: "TG"},
	"229": {mcc: "616", mnc: "01", lg: "fr", lc: "BJ"},
	"230": {mcc: "617", mnc: "01", lg: "en", lc: "MU"},
	"231": {mcc: "618", mnc: "01", lg: "en", lc: "LR"},
	"232": {mcc: "619", mnc: "01", lg: "en", lc: "SL"},
	"233": {mcc: "620", mnc: "01", lg: "en", lc: "GH"},
	"234": {mcc: "621", mnc: "20", lg: "en", lc: "NG"},
	"235": {mcc: "622", mnc: "01", lg: "ar", lc: "TD"},
	"236": {mcc: "623", mnc: "01", lg: "fr", lc: "CF"},
	"237": {mcc: "624", mnc: "01", lg: "en", lc: "CM"},
	"238": {mcc: "625", mnc: "01", lg: "pt", lc: "CV"},
	"239": {mcc: "626", mnc: "01", lg: "pt", lc: "ST"},
	"240": {mcc: "627", mnc: "01", lg: "fr", lc: "GQ"},
	"241": {mcc: "628", mnc: "01", lg: "fr", lc: "GA"},
	"242": {mcc: "629", mnc: "01", lg: "fr", lc: "CG"},
	"243": {mcc: "630", mnc: "01", lg: "fr", lc: "CD"},
	"244": {mcc: "631", mnc: "02", lg: "pt", lc: "AO"},
	"245": {mcc: "632", mnc: "01", lg: "pt", lc: "GW"},
	"248": {mcc: "633", mnc: "01", lg: "en", lc: "SC"},
	"249": {mcc: "634", mnc: "01", lg: "ar", lc: "SD"},
	"250": {mcc: "635", mnc: "10", lg: "en", lc: "RW"},
	"251": {mcc: "636", mnc: "01", lg: "am", lc: "ET"},
	"252": {mcc: "637", mnc: "01", lg: "ar", lc: "SO"},
	"253": {mcc: "638", mnc: "01", lg: "ar", lc: "DJ"},
	"254": {mcc: "639", mnc: "02", lg: "en", lc: "KE"},
	"255": {mcc: "640", mnc: "02", lg: "sw", lc: "TZ"},
	"256": {mcc: "641", mnc: "10", lg: "en", lc: "UG"},
	"257": {mcc: "642", mnc: "01", lg: "fr", lc: "BI"},
	"258": {mcc: "643", mnc: "01", lg: "pt", lc: "MZ"},
	"260": {mcc: "645", mnc: "01", lg: "en", lc: "ZM"},
	"261": {mcc: "646", mnc: "01", lg: "fr", lc: "MG"},
	"263": {mcc: "648", mnc: "01", lg: "en", lc: "ZW"},
	"264": {mcc: "649", mnc: "01", lg: "af", lc: "NA"},
	"265": {mcc: "650", mnc: "01", lg: "en", lc: "MW"},
	"266": {mcc: "651", mnc: "01", lg: "en", lc: "LS"},
	"267": {mcc: "652", mnc: "01", lg: "en", lc: "BW"},
	"268": {mcc: "653", mnc: "02", lg: "en", lc: "SZ"},
	"269": {mcc: "654", mnc: "01", lg: "ar", lc: "KM"},
	"290": {mcc: "658", mnc: "01", lg: "en", lc: "SH"},
	"291": {mcc: "657", mnc: "01", lg: "ar", lc: "ER"},
	"297": {mcc: "363", mnc: "01", lg: "nl", lc: "AW"},
	"298": {mcc: "288", mnc: "01", lg: "da", lc: "FO"},
	"299": {mcc: "290", mnc: "01", lg: "kl", lc: "GL"},
	"350": {mcc: "266", mnc: "01", lg: "en", lc: "GI"},
	"351": {mcc: "268", mnc: "01", lg: "pt", lc: "PT"},
	"352": {mcc: "270", mnc: "01", lg: "de", lc: "LU"},
	"353": {mcc: "272", mnc: "01", lg: "en", lc: "IE"},
	"354": {mcc: "274", mnc: "01", lg: "is", lc: "IS"},
	"355": {mcc: "276", mnc: "01", lg: "sq", lc: "AL"},
	"356": {mcc: "278", mnc: "01", lg: "en", lc: "MT"},
	"357": {mcc: "280", mnc: "01", lg: "el", lc: "CY"},
	"358": {mcc: "244", mnc: "03", lg: "fi", lc: "FI"},
	"359": {mcc: "284", mnc: "01", lg: "bg", lc: "BG"},
	"370": {mcc: "246", mnc: "01", lg: "lt", lc: "LT"},
	"371": {mcc: "247", mnc: "01", lg: "lv", lc: "LV"},
	"372": {mcc: "248", mnc: "01", lg: "et", lc: "EE"},
	"373": {mcc: "259", mnc: "01", lg: "ro", lc: "MD"},
	"374": {mcc: "283", mnc: "01", lg: "hy", lc: "AM"},
	"375": {mcc: "257", mnc: "01", lg: "be", lc: "BY"},
	"376": {mcc: "213", mnc: "03", lg: "ca", lc: "AD"},
	"377": {mcc: "212", mnc: "10", lg: "fr", lc: "MC"},
	"378": {mcc: "292", mnc: "01", lg: "it", lc: "SM"},
	"380": {mcc: "255", mnc: "01", lg: "uk", lc: "UA"},
	"381": {mcc: "220", mnc: "01", lg: "sr", lc: "RS"},
	"382": {mcc: "297", mnc: "01", lg: "en", lc: "ME"},
	"383": {mcc: "221", mnc: "01", lg: "sq", lc: "XK"},
	"385": {mcc: "219", mnc: "01", lg: "hr", lc: "HR"},
	"386": {mcc: "293", mnc: "10", lg: "sl", lc: "SI"},
	"387": {mcc: "218", mnc: "03", lg: "bs", lc: "BA"},
	"389": {mcc: "294", mnc: "01", lg: "mk", lc: "MK"},
	"420": {mcc: "230", mnc: "01", lg: "cs", lc: "CZ"},
	"421": {mcc: "231", mnc: "01", lg: "sk", lc: "SK"},
	"423": {mcc: "295", mnc: "01", lg: "de", lc: "LI"},
	"500": {mcc: "750", mnc: "001", lg: "en", lc: "FK"},
	"501": {mcc: "702", mnc: "67", lg: "en", lc: "BZ"},
	"502": {mcc: "704", mnc: "01", lg: "es", lc: "GT"},
	"503": {mcc: "706", mnc: "01", lg: "es", lc: "SV"},
	"504": {mcc: "708", mnc: "001", lg: "es", lc: "HN"},
	"505": {mcc: "710", mnc: "21", lg: "es", lc: "NI"},
	"506": {mcc: "712", mnc: "01", lg: "es", lc: "CR"},
	"507": {mcc: "714", mnc: "01", lg: "es", lc: "PA"},
	"508": {mcc: "308", mnc: "01", lg: "fr", lc: "PM"},
	"509": {mcc: "372", mnc: "02", lg: "fr", lc: "HT"},
	"591": {mcc: "736", mnc: "01", lg: "ay", lc: "BO"},
	"592": {mcc: "738", mnc: "00", lg: "en", lc: "GY"},
	"593": {mcc: "740", mnc: "00", lg: "es", lc: "EC"},
	"594": {mcc: "340", mnc: "01", lg: "fr", lc: "GF"},
	"595": {mcc: "744", mnc: "01", lg: "gn", lc: "PY"},
	"597": {mcc: "746", mnc: "02", lg: "nl", lc: "SR"},
	"598": {mcc: "748", mnc: "01", lg: "es", lc: "UY"},
	"670": {mcc: "514", mnc: "01", lg: "pt", lc: "TL"},
	"672": {mcc: "505", mnc: "10", lg: "en", lc: "NF"},
	"673": {mcc: "528", mnc: "02", lg: "ms", lc: "BN"},
	"674": {mcc: "536", mnc: "02", lg: "en", lc: "NR"},
	"675": {mcc: "537", mnc: "01", lg: "en", lc: "PG"},
	"676": {mcc: "539", mnc: "01", lg: "en", lc: "TO"},
	"677": {mcc: "540", mnc: "01", lg: "en", lc: "SB"},
	"678": {mcc: "541", mnc: "00", lg: "bi", lc: "VU"},
	"679": {mcc: "542", mnc: "01", lg: "en", lc: "FJ"},
	"680": {mcc: "552", mnc: "01", lg: "en", lc: "PW"},
	"681": {mcc: "543", mnc: "01", lg: "fr", lc: "WF"},
	"682": {mcc: "548", mnc: "01", lg: "en", lc: "CK"},
	"683": {mcc: "555", mnc: "01", lg: "en", lc: "NU"},
	"685": {mcc: "549", mnc: "01", lg: "en", lc: "WS"},
	"686": {mcc: "545", mnc: "01", lg: "en", lc: "KI"},
	"687": {mcc: "546", mnc: "01", lg: "fr", lc: "NC"},
	"688": {mcc: "553", mnc: "01", lg: "en", lc: "TV"},
	"689": {mcc: "547", mnc: "05", lg: "fr", lc: "PF"},
	"690": {mcc: "554", mnc: "01", lg: "en", lc: "TK"},
	"691": {mcc: "550", mnc: "01", lg: "en", lc: "FM"},
	"692": {mcc: "551", mnc: "01", lg: "en", lc: "MH"},
	"850": {mcc: "467", mnc: "05", lg: "ko", lc: "KP"},
	"852": {mcc: "454", mnc: "00", lg: "en", lc: "HK"},
	"853": {mcc: "455", mnc: "00", lg: "pt", lc: "MO"},
	"855": {mcc: "456", mnc: "01", lg: "km", lc: "KH"},
	"856": {mcc: "457", mnc: "01", lg: "lo", lc: "LA"},
	"880": {mcc: "470", mnc: "01", lg: "bn", lc: "BD"},
	"886": {mcc: "466", mnc: "01", lg: "zh", lc: "TW"},
	"960": {mcc: "472", mnc: "01", lg: "dv", lc: "MV"},
	"961": {mcc: "415", mnc: "01", lg: "ar", lc: "LB"},
	"962": {mcc: "416", mnc: "01", lg: "ar", lc: "JO"},
	"963": {mcc: "417", mnc: "01", lg: "ar", lc: "SY"},
	"964": {mcc: "418", mnc: "00", lg: "ar", lc: "IQ"},
	"965": {mcc: "419", mnc: "02", lg: "ar", lc: "KW"},
	"966": {mcc: "420", mnc: "01", lg: "ar", lc: "SA"},
	"967": {mcc: "421", mnc: "01", lg: "ar", lc: "YE"},
	"968": {mcc: "422", mnc: "02", lg: "ar", lc: "OM"},
	"970": {mcc: "425", mnc: "05", lg: "ar", lc: "PS"},
	"971": {mcc: "424", mnc: "02", lg: "ar", lc: "AE"},
	"972": {mcc: "425", mnc: "01", lg: "he", lc: "IL"},
	"973": {mcc: "426", mnc: "01", lg: "ar", lc: "BH"},
	"974": {mcc: "427", mnc: "01", lg: "ar", lc: "QA"},
	"975": {mcc: "402", mnc: "11", lg: "dz", lc: "BT"},
	"976": {mcc: "428", mnc: "88", lg: "mn", lc: "MN"},
	"977": {mcc: "429", mnc: "01", lg: "ne", lc: "NP"},
	"992": {mcc: "436", mnc: "01", lg: "ru", lc: "TJ"},
	"993": {mcc: "438", mnc: "02", lg: "ru", lc: "TM"},
	"994": {mcc: "400", mnc: "01", lg: "az", lc: "AZ"},
	"995": {mcc: "282", mnc: "01", lg: "ka", lc: "GE"},
	"996": {mcc: "437", mnc: "01", lg: "ky", lc: "KG"},
	"998": {mcc: "434", mnc: "03", lg: "ru", lc: "UZ"},
}
