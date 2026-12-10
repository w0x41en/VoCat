package ims

import (
	"testing"

	"vocat/internal/vowifi"
)

func TestDeliveryReportTargetsOrderAndPromotion(t *testing.T) {
	session := &Session{provider: &Provider{}, request: vowifi.IMSRequest{Identity: vowifi.SIMIdentity{SMSC: "+447700900001"}}}
	request := &sipRequest{Headers: map[string][]string{
		"p-asserted-identity": {"<sip:ipsmgw.ims.example.test>"},
		"from":                {"<sip:+447700900002@ims.example.test>;tag=a"},
	}}
	targets := session.deliveryReportTargets(request, "+447700900003")
	want := []string{
		"tel:+447700900003",
		"sip:ipsmgw.ims.example.test",
		"sip:+447700900003@ipsmgw.ims.example.test",
	}
	if len(targets) != len(want) {
		t.Fatalf("targets = %#v", targets)
	}
	for index, uri := range want {
		if targets[index].uri != uri {
			t.Fatalf("target %d = %q, want %q", index, targets[index].uri, uri)
		}
	}
	session.rememberDeliveryRoute(deliveryRouteKey("sip:ipsmgw.ims.example.test", ""), "asserted_host")
	promoted := promoteDeliveryRoute(targets, session.acceptedDeliveryRoute("sip:ipsmgw.ims.example.test"))
	if promoted[0].source != "asserted_host" || len(promoted) != 3 {
		t.Fatalf("promoted = %#v", promoted)
	}

	userAsserted := &sipRequest{Headers: map[string][]string{"p-asserted-identity": {"<tel:+447700900004>"}}}
	if targets := session.deliveryReportTargets(userAsserted, ""); targets[0].uri != "tel:+447700900004" || targets[1].source != "identity_smsc" {
		t.Fatalf("targets = %#v", targets)
	}
}

func TestParseRPDURecordsServiceCentre(t *testing.T) {
	// RP-DATA n->ms, ref 5, RP-OA +447700900001 (international), no RP-DA, 1-byte TPDU.
	rpdu := []byte{0x01, 0x05, 0x07, 0x91, 0x44, 0x77, 0x00, 0x09, 0x00, 0x10, 0x00, 0x01, 0x04}
	message, err := parseRPDU(rpdu)
	if err != nil {
		t.Fatal(err)
	}
	if message.originating != "+447700900001" {
		t.Fatalf("originating = %q", message.originating)
	}
}
