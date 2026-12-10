package device

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"testing"
	"time"
)

type fakeCardNotification struct {
	seq     uint64
	event   []byte
	address string
	iccid   string
}

// fakeNotifyCard is an eUICC that answers the ES10 commands a delete uses:
// GetEID, GetProfilesInfo, the notification list, DeleteProfile.
type fakeNotifyCard struct {
	t             *testing.T
	eid           []byte
	iccid         string
	installed     bool
	receivers     []string // delete receivers in notificationConfigurationInfo
	notifications []fakeCardNotification
	nextSeq       uint64
	deleteCalls   int
	retrieveFails bool
	filteredEmpty bool // answers a filtered GetProfilesInfo with an empty list
}

var deleteEventBits = []byte{4, 0x10}

func (card *fakeNotifyCard) signed(notification fakeCardNotification) []byte {
	fields := [][]byte{
		derEncode(0x80, encodePositiveInteger(notification.seq)),
		derEncode(0x81, notification.event),
		derEncode(0x0C, []byte(notification.address)),
	}
	if notification.iccid != "" {
		bcd, err := encodeICCID(notification.iccid)
		if err != nil {
			card.t.Fatal(err)
		}
		fields = append(fields, derEncode(0x5A, bcd))
	}
	return derConstruct(0x30, derConstruct(0xBF2F, fields...), derEncode(0x5F37, []byte{0xAA, byte(notification.seq)}))
}

func (card *fakeNotifyCard) exchange(_ context.Context, apdu []byte) ([]byte, int, error) {
	if len(apdu) < 5 || apdu[1] != 0xE2 {
		return nil, 0x6D00, nil
	}
	data := apdu[5 : 5+int(apdu[4])]
	roots := derParse(data)
	if len(roots) != 1 {
		card.t.Fatalf("malformed ES10 request %X", data)
	}
	switch roots[0].tag {
	case 0xBF3E:
		return derConstruct(0xBF3E, derEncode(0x5A, card.eid)), 0x9000, nil
	case 0xBF2D:
		bcd, _ := encodeICCID(card.iccid)
		if !card.installed || (card.filteredEmpty && len(roots[0].children) > 0) {
			return derConstruct(0xBF2D, derConstruct(0xA0)), 0x9000, nil
		}
		if len(roots[0].children) == 0 { // unfiltered list
			return derConstruct(0xBF2D, derConstruct(0xA0, derConstruct(0xE3, derEncode(0x5A, bcd)))), 0x9000, nil
		}
		var configs [][]byte
		for _, receiver := range card.receivers {
			configs = append(configs, derConstruct(0x30, derEncode(0x03, deleteEventBits), derEncode(0x0C, []byte(receiver))))
		}
		// An install-only receiver must not be treated as a delete receiver.
		configs = append(configs, derConstruct(0x30, derEncode(0x03, []byte{7, 0x80}), derEncode(0x0C, []byte("install-only.example.com"))))
		profile := derConstruct(0xE3, derEncode(0x5A, bcd), derConstruct(0xB6, configs...))
		return derConstruct(0xBF2D, derConstruct(0xA0, profile)), 0x9000, nil
	case 0xBF28:
		var metadata [][]byte
		for _, notification := range card.notifications {
			signed := derParse(card.signed(notification))[0]
			metadata = append(metadata, derConstruct(0xBF2F, firstChild(signed.children, 0xBF2F).value))
		}
		return derConstruct(0xBF28, derConstruct(0xA0, metadata...)), 0x9000, nil
	case 0xBF2B:
		if card.retrieveFails {
			return []byte{0xBF, 0x2B, 3, 0x81, 1, 0x7F}, 0x9000, nil
		}
		filter := derFindValue(data, 0x80)
		seq, _ := decodePositiveInteger(filter)
		var list [][]byte
		for _, notification := range card.notifications {
			if filter == nil || notification.seq == seq {
				list = append(list, card.signed(notification))
			}
		}
		return derConstruct(0xBF2B, derConstruct(0xA0, list...)), 0x9000, nil
	case 0xBF30:
		seq, _ := decodePositiveInteger(derFindValue(data, 0x80))
		kept := card.notifications[:0]
		for _, notification := range card.notifications {
			if notification.seq != seq {
				kept = append(kept, notification)
			}
		}
		card.notifications = kept
		return derConstruct(0xBF30, derEncode(0x80, []byte{0})), 0x9000, nil
	case 0xBF33:
		card.deleteCalls++
		if !card.installed {
			return derConstruct(0xBF33, derEncode(0x80, []byte{1})), 0x9000, nil
		}
		card.installed = false
		for _, receiver := range card.receivers {
			card.nextSeq++
			card.notifications = append(card.notifications, fakeCardNotification{
				seq: card.nextSeq, event: deleteEventBits, address: receiver, iccid: card.iccid,
			})
		}
		return derConstruct(0xBF33, derEncode(0x80, []byte{0})), 0x9000, nil
	default:
		// GetEUICCInfo2 and anything else: not supported by this fake.
		return nil, 0x6A88, nil
	}
}

func (card *fakeNotifyCard) close(context.Context) error { return nil }

type fakeJournalKey struct {
	eid string
	seq uint64
}

type fakeNotificationJournal struct {
	records  map[fakeJournalKey]EsimNotificationRecord
	failSave bool
}

func newFakeNotificationJournal() *fakeNotificationJournal {
	return &fakeNotificationJournal{records: make(map[fakeJournalKey]EsimNotificationRecord)}
}

func (journal *fakeNotificationJournal) SaveESIMNotification(_ context.Context, record EsimNotificationRecord) error {
	if journal.failSave {
		return errors.New("disk full")
	}
	key := fakeJournalKey{record.EID, record.SequenceNumber}
	if existing, ok := journal.records[key]; ok {
		record.Raw, record.Attempts, record.LastError, record.Delivered = existing.Raw, existing.Attempts, existing.LastError, existing.Delivered
	}
	journal.records[key] = record
	return nil
}

func (journal *fakeNotificationJournal) RecordESIMNotificationAttempt(_ context.Context, eid string, seq uint64, deliveryErr string, delivered bool) error {
	key := fakeJournalKey{eid, seq}
	record, ok := journal.records[key]
	if !ok {
		return nil
	}
	record.Attempts++
	record.LastError = deliveryErr
	record.Delivered = record.Delivered || delivered
	journal.records[key] = record
	return nil
}

func (journal *fakeNotificationJournal) ESIMNotificationRecords(_ context.Context, eid string) ([]EsimNotificationRecord, error) {
	var records []EsimNotificationRecord
	for key, record := range journal.records {
		if key.eid == eid {
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].SequenceNumber < records[j].SequenceNumber })
	return records, nil
}

func (journal *fakeNotificationJournal) ESIMNotificationRecord(_ context.Context, eid string, seq uint64) (EsimNotificationRecord, bool, error) {
	record, ok := journal.records[fakeJournalKey{eid, seq}]
	return record, ok, nil
}

const (
	testDeleteICCID    = "89441000400128014257"
	testDeleteReceiver = "rsp.example.com"
	testEIDHex         = "89049032000000000000000000000001"
)

type notifyHarness struct {
	card     *fakeNotifyCard
	journal  *fakeNotificationJournal
	manager  *Manager
	channel  *euiccChannel
	sent     []uint64
	probed   []string
	sendErr  error
	probeErr error
}

func newNotifyHarness(t *testing.T) *notifyHarness {
	t.Helper()
	eid, _ := hex.DecodeString(testEIDHex)
	h := &notifyHarness{
		card: &fakeNotifyCard{
			t: t, eid: eid, iccid: testDeleteICCID, installed: true,
			receivers: []string{testDeleteReceiver}, nextSeq: 10,
		},
		journal: newFakeNotificationJournal(),
		manager: &Manager{},
	}
	h.manager.SetESIMNotificationJournal(h.journal)
	h.channel = &euiccChannel{qmiSession: &notifyCardSession{card: h.card}}
	originalSend, originalProbe := sendNotificationToReceiver, probeNotificationReceiver
	t.Cleanup(func() { sendNotificationToReceiver, probeNotificationReceiver = originalSend, originalProbe })
	sendNotificationToReceiver = func(_ context.Context, _ string, raw []byte) error {
		notification, err := parsePendingNotification(raw)
		if err != nil {
			t.Fatalf("sent an unparsable notification: %v", err)
		}
		if h.sendErr != nil {
			return h.sendErr
		}
		h.sent = append(h.sent, notification.SequenceNumber)
		return nil
	}
	probeNotificationReceiver = func(_ context.Context, address string) error {
		h.probed = append(h.probed, address)
		return h.probeErr
	}
	return h
}

func (h *notifyHarness) delete(force bool) (*EsimDeleteResult, error) {
	request, err := buildDeleteProfileRequest(testDeleteICCID)
	if err != nil {
		panic(err)
	}
	return h.manager.deleteProfileOnChannel(context.Background(), h.channel, "dev", testDeleteICCID, "", request, EsimDeleteOptions{Force: force})
}

func TestDeleteKeepsProfileWhenReceiverUnreachable(t *testing.T) {
	h := newNotifyHarness(t)
	h.probeErr = errors.New("dial tcp: i/o timeout")

	_, err := h.delete(false)
	if !errors.Is(err, ErrESIMDeleteNotificationPreflight) {
		t.Fatalf("err = %v, want preflight failure", err)
	}
	if h.card.deleteCalls != 0 || !h.card.installed {
		t.Fatalf("profile was deleted despite an unreachable receiver")
	}
	if len(h.probed) != 1 || h.probed[0] != testDeleteReceiver {
		t.Fatalf("probed = %v, want only the delete receiver", h.probed)
	}
}

func TestDeleteKeepsProfileWhenOlderNotificationFails(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.notifications = []fakeCardNotification{{seq: 5, event: []byte{7, 0x80}, address: testDeleteReceiver, iccid: testDeleteICCID}}
	h.sendErr = errors.New("receiver returned HTTP 503")

	_, err := h.delete(false)
	if !errors.Is(err, ErrESIMDeleteNotificationPreflight) {
		t.Fatalf("err = %v, want preflight failure", err)
	}
	if h.card.deleteCalls != 0 {
		t.Fatal("profile was deleted while an older notification to the same receiver failed")
	}
	record, ok := h.journal.records[fakeJournalKey{testEIDHex, 5}]
	if !ok || len(record.Raw) == 0 || record.Attempts != 1 || record.LastError == "" {
		t.Fatalf("older notification not kept locally with its failure: %#v", record)
	}
	if len(h.probed) != 0 {
		t.Fatalf("probed %v although a real delivery attempt already answered", h.probed)
	}
}

func TestDeleteDeliversNotificationAndRecordsIt(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.notifications = []fakeCardNotification{{seq: 5, event: []byte{7, 0x80}, address: testDeleteReceiver}}

	result, err := h.delete(false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if result.Notification != EsimDeleteNotificationDelivered || !result.NotificationStored {
		t.Fatalf("result = %#v", result)
	}
	// The older notification is flushed by the preflight, then the delete event.
	if len(h.sent) != 2 || h.sent[0] != 5 || h.sent[1] != 11 {
		t.Fatalf("sent = %v, want [5 11]", h.sent)
	}
	if len(h.probed) != 0 {
		t.Fatalf("probed = %v; the acknowledged older notification already proved reachability", h.probed)
	}
	if len(h.card.notifications) != 0 {
		t.Fatalf("acknowledged notifications left on card: %v", h.card.notifications)
	}
	record := h.journal.records[fakeJournalKey{testEIDHex, 11}]
	if !record.Delivered || record.Event != "delete" || record.ICCID != testDeleteICCID || len(record.Raw) == 0 {
		t.Fatalf("delete notification record = %#v", record)
	}
}

func TestForcedDeleteKeepsUndeliveredNotificationLocally(t *testing.T) {
	h := newNotifyHarness(t)
	h.probeErr = errors.New("no route to host")
	h.sendErr = errors.New("no route to host")

	result, err := h.delete(true)
	if err != nil {
		t.Fatalf("forced delete: %v", err)
	}
	if h.card.installed || len(h.probed) != 0 {
		t.Fatalf("forced delete: installed=%t probed=%v", h.card.installed, h.probed)
	}
	if result.Notification != EsimDeleteNotificationPending || !result.NotificationStored || result.Warning == "" {
		t.Fatalf("result = %#v", result)
	}
	record, ok := h.journal.records[fakeJournalKey{testEIDHex, 11}]
	if !ok || record.Delivered || record.Attempts != 1 || !bytes.Equal(record.Raw, h.card.signed(h.card.notifications[0])) {
		t.Fatalf("pending delete notification not kept: %#v", record)
	}
	if len(h.card.notifications) != 1 {
		t.Fatal("an unacknowledged notification must stay on the eUICC as well")
	}
}

func TestDeleteReportsUnstoredPendingNotification(t *testing.T) {
	h := newNotifyHarness(t)
	h.sendErr = errors.New("HTTP 500")
	h.journal.failSave = true

	result, err := h.delete(false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if result.Notification != EsimDeleteNotificationPending || result.NotificationStored {
		t.Fatalf("result = %#v, want pending and not stored", result)
	}
}

func TestDeleteWithoutConfiguredReceiverSkipsPreflight(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.receivers = nil
	h.probeErr = errors.New("must not be probed")

	result, err := h.delete(false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if result.Notification != EsimDeleteNotificationNone || len(h.probed) != 0 || h.card.installed {
		t.Fatalf("result=%#v probed=%v installed=%t", result, h.probed, h.card.installed)
	}
}

func TestDeleteMissingProfileDoesNotSendDelete(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.installed = false

	_, err := h.delete(false)
	if !errors.Is(err, ErrESIMDeleteProfileNotFound) || h.card.deleteCalls != 0 {
		t.Fatalf("err=%v deleteCalls=%d", err, h.card.deleteCalls)
	}
}

func TestCollectNotificationsBacksUpCardAndListsLocalOnly(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.notifications = []fakeCardNotification{{seq: 7, event: deleteEventBits, address: testDeleteReceiver, iccid: testDeleteICCID}}
	h.journal.records[fakeJournalKey{testEIDHex, 3}] = EsimNotificationRecord{
		EID: testEIDHex, SequenceNumber: 3, Event: "delete", Address: "gone.example.com", Raw: []byte{0x30, 0}, Attempts: 2, LastError: "timeout",
	}

	items, err := h.manager.collectNotifications(context.Background(), h.channel, "dev", "A0000005591010FFFFFFFF8900000100")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %#v", items)
	}
	if card := items[0]; card.SequenceNumber != 7 || !card.OnCard || !card.Stored {
		t.Fatalf("card item = %#v, want backed up", card)
	}
	if _, ok := h.journal.records[fakeJournalKey{testEIDHex, 7}]; !ok {
		t.Fatal("card notification was not saved locally while listing")
	}
	if local := items[1]; local.SequenceNumber != 3 || local.OnCard || !local.Stored || !local.CanRetry || local.LastError != "timeout" {
		t.Fatalf("local item = %#v", local)
	}
}

func TestProfileNotificationConfigRequestAndParse(t *testing.T) {
	request, err := buildProfileNotificationConfigRequest(testDeleteICCID)
	if err != nil {
		t.Fatal(err)
	}
	bcd, _ := encodeICCID(testDeleteICCID)
	want := derConstruct(0xBF2D, derConstruct(0xA0, derEncode(0x5A, bcd)), derEncode(0x5C, []byte{0x5A, 0xB6}))
	if !bytes.Equal(request, want) {
		t.Fatalf("request = %X, want %X", request, want)
	}

	card := &fakeNotifyCard{t: t, iccid: testDeleteICCID, installed: true, receivers: []string{"a.example.com", "a.example.com", "b.example.com"}}
	payload, _, _ := card.exchange(context.Background(), append([]byte{0x80, 0xE2, 0x91, 0, byte(len(request))}, request...))
	receivers, found, err := parseDeleteNotificationReceivers(payload, testDeleteICCID)
	if err != nil || !found || len(receivers) != 2 || receivers[0] != "a.example.com" || receivers[1] != "b.example.com" {
		t.Fatalf("receivers=%v found=%t err=%v", receivers, found, err)
	}
	if _, found, err := parseDeleteNotificationReceivers(payload, "89000000000000000001"); found || err != nil {
		t.Fatalf("other ICCID: found=%t err=%v", found, err)
	}
	if _, _, err := parseDeleteNotificationReceivers([]byte{0xBF, 0x2D, 3, 0x81, 1, 0x7F}, testDeleteICCID); err == nil {
		t.Fatal("an eUICC error result must be reported")
	}
}

func TestCollectNotificationsReportsUnreadableCardCopyAsUnstored(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.retrieveFails = true
	h.card.notifications = []fakeCardNotification{{seq: 7, event: deleteEventBits, address: testDeleteReceiver}}

	items, err := h.manager.collectNotifications(context.Background(), h.channel, "dev", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].OnCard || items[0].Stored {
		t.Fatalf("items = %#v, want one card-only notification", items)
	}
}

func TestDeleteWhenFilteredProfileLookupIsEmpty(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.filteredEmpty = true

	if _, err := h.delete(false); !errors.Is(err, ErrESIMDeleteNotificationPreflight) || h.card.deleteCalls != 0 {
		t.Fatalf("err=%v deleteCalls=%d; an installed profile must not be reported missing", err, h.card.deleteCalls)
	}
	result, err := h.delete(true)
	if err != nil || h.card.installed {
		t.Fatalf("forced delete: err=%v installed=%t", err, h.card.installed)
	}
	// Without known receivers the new notification is still found by watermark.
	if result.Notification != EsimDeleteNotificationDelivered || len(h.sent) != 1 {
		t.Fatalf("result=%#v sent=%v", result, h.sent)
	}
}

func TestDeliveredNotificationStaysOnCardWithoutLocalCopy(t *testing.T) {
	h := newNotifyHarness(t)
	h.journal.failSave = true

	result, err := h.delete(false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if result.Notification != EsimDeleteNotificationDelivered || result.NotificationStored || result.Warning == "" {
		t.Fatalf("result = %#v, want delivered, not stored, with a warning", result)
	}
	if len(h.sent) != 1 || len(h.card.notifications) != 1 {
		t.Fatalf("sent=%v card=%v; an acknowledged notification without a local copy must stay on the eUICC", h.sent, h.card.notifications)
	}
}

func TestForcedDeleteStillRequiresLocalCopy(t *testing.T) {
	for name, setup := range map[string]func(*notifyHarness){
		"no journal": func(h *notifyHarness) { h.manager.SetESIMNotificationJournal(nil) },
		"retrieve broken on empty card": func(h *notifyHarness) {
			h.card.retrieveFails = true
		},
		"retrieve broken with older notification": func(h *notifyHarness) {
			h.card.retrieveFails = true
			h.card.notifications = []fakeCardNotification{{seq: 5, event: []byte{7, 0x80}, address: "other.example.com"}}
		},
		"journal cannot save older notification": func(h *notifyHarness) {
			h.journal.failSave = true
			h.card.notifications = []fakeCardNotification{{seq: 5, event: []byte{7, 0x80}, address: "other.example.com"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newNotifyHarness(t)
			setup(h)
			_, err := h.delete(true)
			if !errors.Is(err, ErrESIMDeleteNotificationArchive) {
				t.Fatalf("err = %v, want local-copy failure", err)
			}
			if h.card.deleteCalls != 0 || !h.card.installed || len(h.sent) != 0 {
				t.Fatalf("deleteCalls=%d installed=%t sent=%v", h.card.deleteCalls, h.card.installed, h.sent)
			}
		})
	}
}

func TestDeletePreflightKeepsUnrelatedCardNotificationsWithoutSending(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.notifications = []fakeCardNotification{{seq: 4, event: []byte{7, 0x80}, address: "other.example.com"}}

	if _, err := h.delete(false); err != nil {
		t.Fatalf("delete: %v", err)
	}
	record, ok := h.journal.records[fakeJournalKey{testEIDHex, 4}]
	if !ok || len(record.Raw) == 0 || record.Delivered || record.Attempts != 0 {
		t.Fatalf("unrelated notification record = %#v, want kept and untouched", record)
	}
	if len(h.sent) != 1 || h.sent[0] != 11 {
		t.Fatalf("sent = %v, want only the delete event", h.sent)
	}
	if len(h.card.notifications) != 1 || h.card.notifications[0].seq != 4 {
		t.Fatalf("card = %v, want the unrelated notification still there", h.card.notifications)
	}
}

func TestAcknowledgedNotificationKeptOnCardWhenLocalCopyDiffers(t *testing.T) {
	h := newNotifyHarness(t)
	if err := h.manager.bindNotificationJournal(context.Background(), h.channel, "dev", ""); err != nil {
		t.Fatal(err)
	}
	h.card.notifications = []fakeCardNotification{{seq: 9, event: deleteEventBits, address: testDeleteReceiver}}
	// An earlier, different notification under the same sequence number.
	h.journal.records[fakeJournalKey{testEIDHex, 9}] = EsimNotificationRecord{
		EID: testEIDHex, SequenceNumber: 9, Address: testDeleteReceiver, Raw: []byte{0x30, 0},
	}
	notification, err := parsePendingNotification(h.card.signed(h.card.notifications[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.channel.deliverNotification(context.Background(), notification); err != nil {
		t.Fatal(err)
	}
	if len(h.sent) != 1 || len(h.card.notifications) != 1 {
		t.Fatalf("sent=%v card=%v; the card holds the only copy of this body", h.sent, h.card.notifications)
	}
}

func TestCollectNotificationsListsDeliveredRecords(t *testing.T) {
	h := newNotifyHarness(t)
	deliveredAt := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)
	h.journal.records[fakeJournalKey{testEIDHex, 3}] = EsimNotificationRecord{
		EID: testEIDHex, SequenceNumber: 3, Event: "delete", Address: testDeleteReceiver, Raw: []byte{0x30, 0},
		Attempts: 1, Delivered: true, DeliveredAt: deliveredAt,
	}

	items, err := h.manager.collectNotifications(context.Background(), h.channel, "dev", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("items = %#v", items)
	}
	item := items[0]
	if !item.Delivered || item.DeliveredAt == nil || !item.DeliveredAt.Equal(deliveredAt) || !item.CanRetry || item.OnCard {
		t.Fatalf("item = %#v, want a re-sendable delivered record", item)
	}
}

func TestArchiveChannelNotificationsKeepsWithoutSending(t *testing.T) {
	h := newNotifyHarness(t)
	h.card.notifications = []fakeCardNotification{
		{seq: 5, event: []byte{7, 0x80}, address: testDeleteReceiver},
		{seq: 6, event: deleteEventBits, address: "other.example.com"},
	}
	if err := h.manager.bindNotificationJournal(context.Background(), h.channel, "dev", ""); err != nil {
		t.Fatal(err)
	}
	if err := h.manager.archiveChannelNotifications(context.Background(), h.channel, "dev"); err != nil {
		t.Fatal(err)
	}
	if len(h.journal.records) != 2 || len(h.sent) != 0 || len(h.card.notifications) != 2 {
		t.Fatalf("records=%d sent=%v card=%d", len(h.journal.records), h.sent, len(h.card.notifications))
	}
}

// notifyCardSession presents the fake card as the native QMI APDU session the
// dev eUICC channel talks to.
type notifyCardSession struct {
	notificationFallbackSession
	card *fakeNotifyCard
}

func (session *notifyCardSession) SendAPDU(ctx context.Context, _ uint8, _ uint8, apdu []byte) ([]byte, error) {
	body, sw, err := session.card.exchange(ctx, apdu)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), body...), byte(sw>>8), byte(sw)), nil
}
