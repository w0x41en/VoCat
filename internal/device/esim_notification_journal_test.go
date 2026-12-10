package device

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

type memoryNotificationJournal struct {
	mu       sync.Mutex
	records  map[uint64]EsimNotificationRecord
	attempts []error
}

func (journal *memoryNotificationJournal) SaveESIMNotification(_ context.Context, record EsimNotificationRecord) error {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.records == nil {
		journal.records = make(map[uint64]EsimNotificationRecord)
	}
	if _, exists := journal.records[record.SequenceNumber]; !exists {
		journal.records[record.SequenceNumber] = record
	}
	return nil
}

func (journal *memoryNotificationJournal) RecordESIMNotificationAttempt(_ context.Context, _ string, sequenceNumber uint64, deliveryErr string, delivered bool) error {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.records == nil {
		journal.records = make(map[uint64]EsimNotificationRecord)
	}
	record := journal.records[sequenceNumber]
	record.Attempts++
	record.LastError = deliveryErr
	record.Delivered = record.Delivered || delivered
	journal.records[sequenceNumber] = record
	return nil
}

func (journal *memoryNotificationJournal) ESIMNotificationRecords(context.Context, string) ([]EsimNotificationRecord, error) {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	var records []EsimNotificationRecord
	for _, record := range journal.records {
		records = append(records, record)
	}
	return records, nil
}

func (journal *memoryNotificationJournal) ESIMNotificationRecord(_ context.Context, _ string, sequenceNumber uint64) (EsimNotificationRecord, bool, error) {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	record, found := journal.records[sequenceNumber]
	return record, found, nil
}

func journalTestNotification(sequence byte) ([]byte, []byte) {
	metadata := derConstruct(0xBF2F, derEncode(0x80, []byte{sequence}), derEncode(0x81, []byte{4, 0x10}), derEncode(0x0C, []byte("notify.example.test")))
	signed := derConstruct(0x30, metadata, derEncode(0x5F37, []byte{1, 2, 3}))
	return signed, derConstruct(0xBF2B, derConstruct(0xA0, signed))
}

func TestArchiveNotificationsKeepsSignedBodyOnce(t *testing.T) {
	signed, retrieved := journalTestNotification(7)
	request := []byte{0x80, 0xE2, 0x91, 0, 8, 0xBF, 0x2B, 5, 0xA0, 3, 0x80, 1, 7, 0}
	session := &notificationFallbackSession{t: t, requests: [][]byte{request}, replies: []notificationFallbackReply{{retrieved, 0x9000, nil}}}
	journal := &memoryNotificationJournal{}
	channel := &euiccChannel{qmiSession: session, journal: &notificationJournalScope{journal: journal, eid: "EID"}}
	listed := []EsimNotification{{SequenceNumber: 7, Address: "notify.example.test"}}
	for round := 0; round < 2; round++ {
		stored, err := channel.archiveNotifications(context.Background(), listed)
		if err != nil || len(stored) != 1 || !bytes.Equal(stored[7].Raw, signed) {
			t.Fatalf("round %d: stored = %#v, %v", round, stored, err)
		}
	}
	if session.calls != 1 {
		t.Fatalf("eUICC reads = %d, want one: a kept notification is not read again", session.calls)
	}
}

func TestSendRetainedNotificationKeepsCardCopyWithoutLocalCopy(t *testing.T) {
	original := sendNotificationToReceiver
	defer func() { sendNotificationToReceiver = original }()
	sendNotificationToReceiver = func(context.Context, string, []byte) error { return nil }
	signed, _ := journalTestNotification(9)
	// No APDU is scripted: removing the card copy would fail the test.
	session := &notificationFallbackSession{t: t}
	journal := &memoryNotificationJournal{}
	channel := &euiccChannel{qmiSession: session, journal: &notificationJournalScope{journal: journal, eid: "EID"}}
	notification := EsimNotification{SequenceNumber: 9, Address: "notify.example.test", raw: signed}
	if err := channel.sendRetainedNotification(context.Background(), notification); err != nil {
		t.Fatal(err)
	}
	if session.calls != 0 {
		t.Fatal("card copy was removed although the journal held no copy")
	}
}

func TestDeliverNotificationRecordsFailedAttempt(t *testing.T) {
	original := sendNotificationToReceiver
	defer func() { sendNotificationToReceiver = original }()
	sendFailure := errors.New("SM-DP+ unreachable")
	sendNotificationToReceiver = func(context.Context, string, []byte) error { return sendFailure }
	signed, _ := journalTestNotification(11)
	journal := &memoryNotificationJournal{}
	channel := &euiccChannel{qmiSession: &notificationFallbackSession{t: t}, journal: &notificationJournalScope{journal: journal, eid: "EID"}}
	err := channel.deliverNotification(context.Background(), EsimNotification{SequenceNumber: 11, Address: "notify.example.test", raw: signed})
	if !errors.Is(err, sendFailure) {
		t.Fatalf("err = %v", err)
	}
	record := journal.records[11]
	if !bytes.Equal(record.Raw, signed) || record.Attempts != 1 || record.LastError == "" || record.Delivered {
		t.Fatalf("record = %#v", record)
	}
}
