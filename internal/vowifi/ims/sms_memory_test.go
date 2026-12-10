package ims

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"vocat/internal/vowifi"
)

// smsMemoryTestRun starts a memory notice, returns the RP-SMMA it sent and
// answers it with the given RP message type and trailing RP bytes.
func smsMemoryTestRun(t *testing.T, session *Session, seen <-chan *sipRequest, rpType byte, rest ...byte) (*sipRequest, error) {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- session.NotifySMSMemoryAvailable(context.Background()) }()
	var smma *sipRequest
	select {
	case smma = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("no RP-SMMA MESSAGE was sent")
	}
	if len(smma.Body) != 2 || smma.Body[0] != 0x06 {
		t.Fatalf("RP-SMMA body %x", smma.Body)
	}
	report := &sipRequest{
		Method: "MESSAGE",
		URI:    "sip:subscriber@example.test",
		Headers: map[string][]string{
			"call-id":      {"rp-report"},
			"cseq":         {"1 MESSAGE"},
			"content-type": {smsContentType},
			"in-reply-to":  {smma.value("Call-ID")},
		},
		Body: append([]byte{rpType, smma.Body[1]}, rest...),
	}
	session.processSMSMessage(report)
	select {
	case err := <-result:
		return smma, err
	case <-time.After(2 * time.Second):
		t.Fatal("the RP report did not complete the notice")
	}
	return nil, nil
}

func TestNotifySMSMemoryAvailableSendsRPSMMAToPSIAndWaitsForRPACK(t *testing.T) {
	aka := &smsPSITestAKA{recordingAKA: &recordingAKA{result: vowifi.AKAResult{RES: []byte{1, 2, 3, 4}}}, psi: smsPSITestURI}
	session, seen, logs := smsPSITestSession(t, aka)
	smma, err := smsMemoryTestRun(t, session, seen, 0x03)
	if err != nil {
		t.Fatalf("NotifySMSMemoryAvailable = %v", err)
	}
	if smma.URI != smsPSITestURI {
		t.Fatalf("RP-SMMA URI = %q", smma.URI)
	}
	if !strings.Contains(logs.String(), "target_source=sim_psi") {
		t.Fatalf("attempt log lacks the PSI source:\n%s", logs.String())
	}
}

// Cards without a usable PSI (Voxi/Vodafone UK 234-15 provisions none) send
// the notice to the numeric service centre, as RP-DATA does.
func TestNotifySMSMemoryAvailableWithoutPSIUsesServiceCentreNumber(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		psi  string
	}{
		{"not provisioned", vowifi.ErrSMSCenterPSINotProvisioned, ""},
		{"read failed", errors.New("card read failed"), ""},
		{"invalid", nil, "https://sms.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aka := &smsPSITestAKA{recordingAKA: &recordingAKA{result: vowifi.AKAResult{RES: []byte{1, 2, 3, 4}}}, psi: tc.psi, err: tc.err}
			session, seen, logs := smsPSITestSession(t, aka)
			smma, err := smsMemoryTestRun(t, session, seen, 0x03)
			if err != nil {
				t.Fatalf("NotifySMSMemoryAvailable = %v", err)
			}
			if smma.URI != "tel:"+smsPSITestCenter {
				t.Fatalf("RP-SMMA URI = %q, want the service centre number", smma.URI)
			}
			if !strings.Contains(logs.String(), "target_source=service_centre_number") {
				t.Fatalf("attempt log lacks the number source:\n%s", logs.String())
			}
		})
	}
}

func TestNotifySMSMemoryAvailableRPErrorIsANetworkRefusal(t *testing.T) {
	aka := &smsPSITestAKA{recordingAKA: &recordingAKA{result: vowifi.AKAResult{RES: []byte{1, 2, 3, 4}}}, err: vowifi.ErrSMSCenterPSINotProvisioned}
	session, seen, _ := smsPSITestSession(t, aka)
	_, err := smsMemoryTestRun(t, session, seen, 0x05, 0x01, 0x15)
	if !errors.Is(err, vowifi.ErrSMSMemoryNoticeRefused) || !errors.Is(err, ErrSMSRejected) {
		t.Fatalf("err = %v, want a network refusal", err)
	}
}

func TestRejectedPSIFallsBackToTelForSubmissionsAndMemoryNotices(t *testing.T) {
	session := &Session{provider: &Provider{aka: &smsPSITestAKA{psi: smsPSITestURI}}}
	if target, err := session.smsTarget(context.Background(), smsPSITestCenter); err != nil || target != smsPSITestURI {
		t.Fatalf("target = %q, %v", target, err)
	}
	session.rejectSMSPSI(&sipResponse{StatusCode: 404})
	if target, _ := session.smsTarget(context.Background(), smsPSITestCenter); target != "tel:"+smsPSITestCenter {
		t.Fatalf("target after rejection = %q", target)
	}
	target, source, err := session.smsMemoryTarget(context.Background(), smsPSITestCenter)
	if err != nil || target != "tel:"+smsPSITestCenter || source != "service_centre_number" {
		t.Fatalf("memory target = %q %q %v", target, source, err)
	}
}
