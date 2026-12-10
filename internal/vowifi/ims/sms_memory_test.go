package ims

import (
	"context"
	"errors"
	"testing"
	"time"

	"vocat/internal/vowifi"
)

func TestNotifySMSMemoryAvailableSendsRPSMMAToPSIAndWaitsForRPACK(t *testing.T) {
	aka := &smsPSITestAKA{recordingAKA: &recordingAKA{result: vowifi.AKAResult{RES: []byte{1, 2, 3, 4}}}, psi: smsPSITestURI}
	session, seen, _ := smsPSITestSession(t, aka)
	result := make(chan error, 1)
	go func() { result <- session.NotifySMSMemoryAvailable(context.Background()) }()
	var smma *sipRequest
	select {
	case smma = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("no RP-SMMA MESSAGE was sent")
	}
	if smma.URI != smsPSITestURI || len(smma.Body) != 2 || smma.Body[0] != 0x06 {
		t.Fatalf("RP-SMMA = URI %q body %x", smma.URI, smma.Body)
	}
	ack := &sipRequest{
		Method: "MESSAGE",
		URI:    "sip:subscriber@example.test",
		Headers: map[string][]string{
			"call-id":      {"rp-ack"},
			"cseq":         {"1 MESSAGE"},
			"content-type": {smsContentType},
			"in-reply-to":  {smma.value("Call-ID")},
		},
		Body: []byte{0x03, smma.Body[1]},
	}
	session.processSMSMessage(ack)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("NotifySMSMemoryAvailable = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RP-ACK did not complete the notice")
	}
}

func TestNotifySMSMemoryAvailableNeedsAUsablePSI(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		psi  string
		want error
	}{
		{"not provisioned", vowifi.ErrSMSCenterPSINotProvisioned, "", vowifi.ErrSMSCenterPSINotProvisioned},
		{"read failed", errors.New("card read failed"), "", vowifi.ErrSMSMemoryPSIUnavailable},
		{"invalid", nil, "https://sms.example.test", vowifi.ErrSMSMemoryPSIUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aka := &smsPSITestAKA{recordingAKA: &recordingAKA{result: vowifi.AKAResult{RES: []byte{1, 2, 3, 4}}}, psi: tc.psi, err: tc.err}
			session, seen, _ := smsPSITestSession(t, aka)
			if err := session.NotifySMSMemoryAvailable(context.Background()); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			select {
			case r := <-seen:
				t.Fatalf("RP-SMMA was sent without a usable PSI: %s", r.URI)
			case <-time.After(50 * time.Millisecond):
			}
			if target, err := session.smsTarget(context.Background(), smsPSITestCenter); err != nil || target != "tel:"+smsPSITestCenter {
				t.Fatalf("ordinary SMS target = %q, %v", target, err)
			}
		})
	}
}

func TestRejectedPSIFallsBackToTelAndStopsMemoryNotices(t *testing.T) {
	session := &Session{provider: &Provider{aka: &smsPSITestAKA{psi: smsPSITestURI}}}
	if target, err := session.smsTarget(context.Background(), smsPSITestCenter); err != nil || target != smsPSITestURI {
		t.Fatalf("target = %q, %v", target, err)
	}
	session.rejectSMSPSI(&sipResponse{StatusCode: 404})
	if target, _ := session.smsTarget(context.Background(), smsPSITestCenter); target != "tel:"+smsPSITestCenter {
		t.Fatalf("target after rejection = %q", target)
	}
	if _, err := session.smsMemoryTarget(context.Background(), smsPSITestCenter); !errors.Is(err, vowifi.ErrSMSMemoryPSIUnavailable) {
		t.Fatalf("memory target err = %v", err)
	}
}
