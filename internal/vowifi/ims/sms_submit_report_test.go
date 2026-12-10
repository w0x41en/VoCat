package ims

import (
	"context"
	"errors"
	"testing"
	"time"
)

func init() {
	// Scripted P-CSCFs in this package answer MESSAGE with 202 and rarely
	// script an RP report; keep TR1M short so those tests do not stall.
	defaultSMSTR1M = 300 * time.Millisecond
}

func TestParseRPReportCarriesCauseAndSubmitReport(t *testing.T) {
	for _, test := range []struct {
		name      string
		rpdu      []byte
		wantType  byte
		wantCause byte
		wantFCS   byte
	}{
		{name: "rp-ack", rpdu: []byte{0x03, 0x07}, wantType: 3},
		{name: "rp-error cause only", rpdu: []byte{0x05, 0x07, 0x01, 0x15}, wantType: 5, wantCause: 21},
		{
			name:     "rp-error with SMS-SUBMIT-REPORT",
			rpdu:     []byte{0x05, 0x07, 0x01, 0x15, 0x41, 0x02, 0x01, 0xFF},
			wantType: 5, wantCause: 21, wantFCS: 0xFF,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			message, err := parseRPDU(test.rpdu)
			if err != nil {
				t.Fatal(err)
			}
			if message.messageType != test.wantType || message.reference != 7 || message.cause != test.wantCause {
				t.Fatalf("message = %#v", message)
			}
			if got := submitReportFailureCause(message.tpdu); got != test.wantFCS {
				t.Fatalf("TP-FCS = 0x%02X, want 0x%02X", got, test.wantFCS)
			}
		})
	}
	if _, err := parseRPDU([]byte{0x05, 0x07}); err == nil {
		t.Fatal("RP-ERROR without a cause was accepted")
	}
}

func TestSMSSubmitReportMatchesByReferenceAndInReplyTo(t *testing.T) {
	session := &Session{}
	transaction, err := session.registerSMSSubmit(9)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.registerSMSSubmit(9); err == nil {
		t.Fatal("duplicate RP reference was registered")
	}
	session.bindSMSSubmitCallID(transaction, "submit-call")
	other := &sipRequest{Headers: map[string][]string{"in-reply-to": {"another-call"}}}
	if session.queueSMSSubmitReport(other, rpMessage{messageType: 5, reference: 9, cause: 21}) {
		t.Fatal("report for another MESSAGE was matched")
	}
	match := &sipRequest{Headers: map[string][]string{"in-reply-to": {"submit-call"}}}
	if !session.queueSMSSubmitReport(match, rpMessage{messageType: 5, reference: 9, cause: 21}) {
		t.Fatal("report was not matched")
	}
	report, err := session.waitSMSSubmitReport(context.Background(), transaction)
	if err != nil || report.cause != 21 {
		t.Fatalf("report = %#v, %v", report, err)
	}
	session.unregisterSMSSubmit(9, transaction)
	if session.rpReferenceActive(9) {
		t.Fatal("RP reference stayed active")
	}
}

func TestSMSSubmitReportTimesOut(t *testing.T) {
	session := &Session{smsTR1M: 10 * time.Millisecond}
	transaction, err := session.registerSMSSubmit(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.waitSMSSubmitReport(context.Background(), transaction); !errors.Is(err, ErrSMSSubmitReportTimeout) {
		t.Fatalf("err = %v", err)
	}
}

func TestAllocateRPReferenceSkipsOutstandingSubmissions(t *testing.T) {
	session := &Session{nextRPReference: 4}
	if _, err := session.registerSMSSubmit(4); err != nil {
		t.Fatal(err)
	}
	if got := session.allocateRPReference(); got != 5 {
		t.Fatalf("allocateRPReference = %d, want 5", got)
	}
}
