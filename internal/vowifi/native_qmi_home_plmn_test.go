package vowifi

import "testing"

func TestNativeQMIHomePLMNPrefersIMSIOverSameCountryOPLHost(t *testing.T) {
	tests := []struct {
		name, imsi, mcc, mnc string
		wantMCC, wantMNC     string
	}{
		{"Lebara UK lists Vodafone UK in OPL", "234870000000001", "234", "15", "234", "87"},
		{"matching OPL is kept", "234150123456789", "234", "15", "234", "15"},
		{"other country is kept (sponsored IMSI)", "204040000000001", "234", "87", "234", "87"},
		{"unknown same-country MVNO uses the OPL MNC length", "234500123456789", "234", "15", "234", "50"},
		{"three-digit MNC length is honoured", "310410123456789", "310", "280", "310", "410"},
		{"empty OPL result passes through", "234870000000001", "", "", "", ""},
	}
	for _, test := range tests {
		mcc, mnc := nativeQMIHomePLMN(test.imsi, test.mcc, test.mnc)
		if mcc != test.wantMCC || mnc != test.wantMNC {
			t.Errorf("%s: got %s-%s, want %s-%s", test.name, mcc, mnc, test.wantMCC, test.wantMNC)
		}
	}
}

func TestLebaraUKDoesNotResolveToVodafoneUKProfile(t *testing.T) {
	mcc, mnc := nativeQMIHomePLMN("234870000000001", "234", "15")
	identity := applyAssignedCarrierRoute(SIMIdentity{
		ICCID: "8944160000000000001", IMSI: "234870000000001", HomeMCC: mcc, HomeMNC: mnc,
	})
	profile := ResolveCarrierProfile(identity)
	if profile.ID == "ipcc-vodafone-uk-23415" {
		t.Fatalf("Lebara UK resolved to %s", profile.ID)
	}
	if want := "epdg.epc.mnc087.mcc234.pub.3gppnetwork.org"; identity.EPDG != want {
		t.Fatalf("ePDG = %q, want %q", identity.EPDG, want)
	}
}
