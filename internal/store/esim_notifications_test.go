package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestESIMNotificationJournal(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vocat.db")
	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	signed := []byte{0x30, 0x03, 0xBF, 0x2F, 0x00}
	notification := ESIMNotification{
		EID: "89049032000000000000000000000001", SequenceNumber: 11, DeviceID: "dev",
		Event: "delete", ICCID: "89441000400128014257", Address: "rsp.example.com", Raw: signed,
	}
	if err := database.SaveESIMNotification(ctx, notification); err != nil {
		t.Fatal(err)
	}
	// Seeing it again must never replace the signed body.
	again := notification
	again.Raw = []byte{0x30, 0x00}
	again.DeviceID = "dev2"
	if err := database.SaveESIMNotification(ctx, again); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordESIMNotificationAttempt(ctx, notification.EID, 11, "HTTP 503", false); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	// The table survives a reopen without a schema version bump.
	database, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	pending, err := database.ESIMNotifications(ctx, "89049032000000000000000000000001")
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %#v, %v", pending, err)
	}
	if got := pending[0]; !bytes.Equal(got.Raw, signed) || got.DeviceID != "dev2" || got.Attempts != 1 || got.LastError != "HTTP 503" {
		t.Fatalf("pending[0] = %#v", got)
	}

	if err := database.RecordESIMNotificationAttempt(ctx, notification.EID, 11, "", true); err != nil {
		t.Fatal(err)
	}
	// A delivered notification stays listed so it can be sent again.
	if listed, _ := database.ESIMNotifications(ctx, notification.EID); len(listed) != 1 || listed[0].DeliveredAt.IsZero() {
		t.Fatalf("delivered notification not kept: %#v", listed)
	}
	if all, err := database.AllESIMNotifications(ctx); err != nil || len(all) != 1 {
		t.Fatalf("all = %#v, %v", all, err)
	}
	record, err := database.ESIMNotificationRecord(ctx, notification.EID, 11)
	if err != nil || record.DeliveredAt.IsZero() || record.Attempts != 2 {
		t.Fatalf("record = %#v, %v", record, err)
	}
	if _, err := database.ESIMNotificationRecord(ctx, notification.EID, 12); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing record err = %v", err)
	}
}
