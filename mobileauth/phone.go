package mobileauth

import (
	"fmt"
	"math/big"
	"strings"
)

var threeDigitCCs = makeSet([]string{
	"211", "212", "213", "216", "218", "220", "221", "222", "223", "224", "225", "226",
	"227", "228", "229", "230", "231", "232", "233", "234", "235", "236", "237", "238",
	"239", "240", "241", "242", "243", "244", "245", "246", "247", "248", "249", "250",
	"251", "252", "253", "254", "255", "256", "257", "258", "260", "261", "262", "263",
	"264", "265", "266", "267", "268", "269", "290", "291", "297", "298", "299", "350",
	"351", "352", "353", "354", "355", "356", "357", "358", "359", "370", "371", "372",
	"373", "374", "375", "376", "377", "378", "380", "381", "382", "383", "385", "386",
	"387", "389", "420", "421", "423", "500", "501", "502", "503", "504", "505", "506",
	"507", "508", "509", "590", "591", "592", "593", "594", "595", "596", "597", "598",
	"599", "670", "672", "673", "674", "675", "676", "677", "678", "679", "680", "681",
	"682", "683", "685", "686", "687", "688", "689", "690", "691", "692", "850", "852",
	"853", "855", "856", "880", "886", "960", "961", "962", "963", "964", "965", "966",
	"967", "968", "970", "971", "972", "973", "974", "975", "976", "977", "992", "993",
	"994", "995", "996", "998",
})

var twoDigitCCs = makeSet([]string{
	"20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45",
	"46", "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61",
	"62", "63", "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94",
	"95", "98",
})

func init() {
	// Backstop: every code in the country table must also be splittable.
	for cc := range countryMeta {
		switch len(cc) {
		case 3:
			threeDigitCCs[cc] = struct{}{}
		case 2:
			twoDigitCCs[cc] = struct{}{}
		}
	}
}

func makeSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[v] = struct{}{}
	}
	return out
}

// ParsePhone splits a full international number into calling code and national
// number without leading zeros, like Java's PhoneNumberUtil and the reference.
func ParsePhone(phoneNumber string) (cc, national string, err error) {
	str := digitsOnly(phoneNumber)
	if len(str) < 2 {
		return "", "", fmt.Errorf("mobileauth: phone number too short")
	}
	if len(str) >= 3 {
		if _, ok := threeDigitCCs[str[:3]]; ok && len(str) > 3 {
			return str[:3], trimLeadingZeros(str[3:]), nil
		}
	}
	if len(str) >= 2 {
		if _, ok := twoDigitCCs[str[:2]]; ok && len(str) > 2 {
			return str[:2], trimLeadingZeros(str[2:]), nil
		}
	}
	return str[:1], trimLeadingZeros(str[1:]), nil
}

func trimLeadingZeros(national string) string {
	trimmed := strings.TrimLeft(national, "0")
	if trimmed == "" {
		return "0"
	}
	// The reference uses BigInt, so arbitrarily long numbers stay exact; big.Int
	// keeps that behaviour without the int64 ceiling.
	if n, ok := new(big.Int).SetString(trimmed, 10); ok {
		return n.String()
	}
	return trimmed
}
