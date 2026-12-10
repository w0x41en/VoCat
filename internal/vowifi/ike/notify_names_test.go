package ike

import (
	"strings"
	"testing"
)

func TestIKENotifyNameCovers3GPPPrivateErrors(t *testing.T) {
	for kind, want := range map[uint16]string{
		8192:  "PDN_CONNECTION_REJECTION",
		9003:  "AUTHORIZATION_REJECTED",
		11005: "IMEI_NOT_ACCEPTED",
		15510: "3GPP TS 24.502 private error type",
		12000: "private error range; not assigned by 3GPP TS 24.302",
		24:    "AUTHENTICATION_FAILED",
		200:   "unallocated by IANA",
	} {
		if got := ikeNotifyName(kind); got != want {
			t.Fatalf("ikeNotifyName(%d) = %q, want %q", kind, got, want)
		}
	}
}

func TestRejectFatalNotificationsNamesPrivateError(t *testing.T) {
	err := rejectFatalNotifications([]payload{makeNotify(8192, []byte{0x01})})
	if err == nil || !strings.Contains(err.Error(), "8192 (PDN_CONNECTION_REJECTION)") ||
		!strings.Contains(err.Error(), "data=01") {
		t.Fatalf("err = %v", err)
	}
}
