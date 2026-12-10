package ims

import (
	"bytes"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestRejectedInviteLogsExplanationAndSDPShape(t *testing.T) {
	var output bytes.Buffer
	session := &Session{transport: "tcp", provider: &Provider{config: Config{Logger: slog.New(slog.NewJSONHandler(&output, nil))}}}
	sdp := "v=0\r\no=- 1 1 IN IP6 2001:db8::1\r\ns=-\r\nc=IN IP6 2001:db8::1\r\nt=0 0\r\n" +
		"m=audio 4000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
	invite, err := parseSIPPacket([]byte(strings.Join([]string{
		"INVITE tel:03453000000;phone-context=+44 SIP/2.0",
		"Call-ID: call@example.test",
		"CSeq: 4 INVITE",
		"From: <tel:+447700900123>;tag=a",
		"To: <tel:03453000000;phone-context=+44>",
		"Accept-Contact: *;" + mmtelFeatureTag,
		"P-Preferred-Service: " + mmtelServiceURN,
		"Content-Type: application/sdp",
		"Content-Length: " + strconv.Itoa(len(sdp)),
		"", sdp,
	}, "\r\n")))
	if err != nil || invite.Request == nil {
		t.Fatalf("parse INVITE: %v", err)
	}
	session.logSIPRequest("ims_sip_request_sent", "tx", invite.Request)
	rejected, err := parseSIPPacket([]byte(strings.Join([]string{
		"SIP/2.0 488 Not Acceptable Here",
		"Call-ID: call@example.test",
		"CSeq: 4 INVITE",
		`Warning: 305 sbc.example.test "Incompatible media format"`,
		`Reason: Q.850;cause=65;text="bearer capability not implemented"`,
		"Content-Length: 0", "", "",
	}, "\r\n")))
	if err != nil || rejected.Response == nil {
		t.Fatalf("parse 488: %v", err)
	}
	session.logSIPResponse("ims_sip_response_received", "rx", rejected.Response)
	logs := output.String()
	for _, want := range []string{
		`"request_uri_form":"tel local phone-context=+44"`,
		`"p_preferred_service":"urn:urn-7:3gpp-service.ims.icsi.mmtel"`,
		`"sdp_family":"IP6"`,
		`"sdp_media":"audio RTP/AVP 8 101"`,
		`"sdp_codecs":"8 PCMA/8000, 101 telephone-event/8000"`,
		`"sdp_direction":"sendrecv"`,
		`"warning":"305 sbc.example.test \"Incompatible media format\""`,
		`"reason_header":"Q.850;cause=65;text=\"bearer capability not implemented\""`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %s:\n%s", want, logs)
		}
	}
	for _, secret := range []string{"03453000000", "7700900123", "2001:db8::1", "4000"} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs leak %q:\n%s", secret, logs)
		}
	}
}

func TestIPSecLogsUseTcpdumpSPIForm(t *testing.T) {
	var output bytes.Buffer
	session := &Session{transport: "tcp", provider: &Provider{config: Config{Logger: slog.New(slog.NewJSONHandler(&output, nil))}}}
	session.logSecurityOffer(3, 0, securityProposal{spiClient: 0x4ebae238, spiServer: 0x07b239d6, portClient: 59292, portServer: 31469})
	session.logIPSecInstalled("initial", IPSecSAConfig{
		LocalIP:         net.ParseIP("2001:db8::1"),
		UEClientSPI:     0x4ebae238,
		UEServerSPI:     0x07b239d6,
		PCSCFClientSPI:  0x1cac9b,
		PCSCFServerSPI:  0x1cac9c,
		UEClientPort:    59292,
		UEServerPort:    31469,
		PCSCFClientPort: 65386,
		PCSCFServerPort: 65385,
	})
	logged := output.String()
	for _, want := range []string{
		`"event":"ims_security_offer"`, `"expires":0`, `"ue_spi_s":"0x07b239d6"`,
		`"event":"ims_ipsec_installed"`, `"pcscf_spi_c":"0x001cac9b"`, `"ue_port_s":31469`,
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("log lacks %s:\n%s", want, logged)
		}
	}
}

func TestSIPTraceDumpRedactsCredentialsAndCoversDialogMethods(t *testing.T) {
	dump := sipTraceDump("SIP/2.0 487 Request Terminated", map[string][]string{
		"authorization": {"Digest response=secret"},
		"reason":        {"Q.850;cause=16"},
	}, nil)
	if strings.Contains(dump, "secret") || !strings.Contains(dump, "reason: Q.850;cause=16") {
		t.Fatalf("dump = %q", dump)
	}
	if !sipTraceMethod("3 INVITE") || !sipTraceMethod("2 REGISTER") || sipTraceMethod("4 MESSAGE") {
		t.Fatal("trace method filter is wrong")
	}
}
