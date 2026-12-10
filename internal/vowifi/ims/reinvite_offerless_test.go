package ims

import (
	"net"
	"strings"
	"testing"
)

func TestOfferlessReINVITEIsAnsweredWithAnOfferAndTheACKAnswerApplied(t *testing.T) {
	media, err := newRTPMedia(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	if err := media.configureRemote([]byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")); err != nil {
		t.Fatal(err)
	}
	call := &imsCall{callID: "call-1", media: media}
	session := &Session{fromTag: "local", calls: map[string]*imsCall{"call-1": call}}
	reinvite := &sipRequest{Method: "INVITE", URI: "sip:ue@example.test", Headers: map[string][]string{
		"via":     {"SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK-1"},
		"from":    {"<sip:peer@example.test>;tag=peer"},
		"to":      {"<sip:ue@example.test>;tag=local"},
		"call-id": {"call-1"},
		"cseq":    {"7 INVITE"},
	}}
	var response string
	session.handleDialogOffer(reinvite, func(packet []byte) error { response = string(packet); return nil }, call)
	if !strings.HasPrefix(response, "SIP/2.0 200") || !strings.Contains(response, "m=audio ") {
		t.Fatalf("offerless re-INVITE response lacks an SDP offer:\n%s", response)
	}
	ack := &sipRequest{Method: "ACK", Headers: map[string][]string{"cseq": {"7 ACK"}},
		Body: []byte("v=0\r\nc=IN IP4 127.0.0.2\r\nm=audio 40002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")}
	if !session.handleReINVITEACK(ack, call) {
		t.Fatal("ACK answer was not matched to the re-INVITE offer")
	}
	if ip := media.remoteIP(); ip == nil || !ip.Equal(net.ParseIP("127.0.0.2")) {
		t.Fatalf("ACK answer was not applied: remote %v", ip)
	}
	if session.handleReINVITEACK(ack, call) {
		t.Fatal("a second ACK matched the same offer")
	}
}
