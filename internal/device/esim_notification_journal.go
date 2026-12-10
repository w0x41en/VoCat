package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Ported from dev-legacy ad9ebcf/0821280/7d1554e.

// EsimNotificationRecord is a signed eUICC notification kept outside the card.
// The eUICC holds only a handful of notifications and drops them on memory
// reset, so VoCat keeps its own copy until the receiver acknowledges it.
type EsimNotificationRecord struct {
	EID            string
	DeviceID       string
	AIDHex         string
	SequenceNumber uint64
	Event          string
	ICCID          string
	Address        string
	Raw            []byte
	Attempts       int
	LastError      string
	Delivered      bool
	DeliveredAt    time.Time
}

// EsimNotificationJournal persists notifications by EID and sequence number.
// Records are never deleted: a delivered one stays as the record of what was
// reported and can be sent again. Lookup returns found=false, not an error,
// for an unknown notification.
type EsimNotificationJournal interface {
	SaveESIMNotification(ctx context.Context, record EsimNotificationRecord) error
	RecordESIMNotificationAttempt(ctx context.Context, eid string, sequenceNumber uint64, deliveryErr string, delivered bool) error
	ESIMNotificationRecords(ctx context.Context, eid string) ([]EsimNotificationRecord, error)
	ESIMNotificationRecord(ctx context.Context, eid string, sequenceNumber uint64) (EsimNotificationRecord, bool, error)
}

// SetESIMNotificationJournal installs the store that keeps notifications
// locally. Without one, notifications live only on the eUICC.
func (manager *Manager) SetESIMNotificationJournal(journal EsimNotificationJournal) {
	manager.esimJournalMu.Lock()
	manager.esimJournal = journal
	manager.esimJournalMu.Unlock()
}

func (manager *Manager) notificationJournal() EsimNotificationJournal {
	manager.esimJournalMu.RLock()
	defer manager.esimJournalMu.RUnlock()
	return manager.esimJournal
}

// notificationJournalScope binds the journal to one open eUICC channel. A nil
// scope is valid and records nothing.
type notificationJournalScope struct {
	journal  EsimNotificationJournal
	logger   *slog.Logger
	eid      string
	deviceID string
	aidHex   string
}

var errNotificationJournalUnavailable = errors.New("esim: no local notification store is configured")

// bindNotificationJournal reads the channel's EID and attaches the journal.
// It returns errNotificationJournalUnavailable when no journal is installed.
func (manager *Manager) bindNotificationJournal(ctx context.Context, channel *euiccChannel, id, aidHex string) error {
	journal := manager.notificationJournal()
	if journal == nil {
		return errNotificationJournalUnavailable
	}
	eid, err := channel.getEID(ctx)
	if err != nil {
		return fmt.Errorf("esim: read EID for the notification journal: %w", err)
	}
	channel.journal = &notificationJournalScope{
		journal:  journal,
		logger:   manager.logger,
		eid:      eid,
		deviceID: id,
		aidHex:   strings.ToUpper(strings.TrimSpace(aidHex)),
	}
	return nil
}

func (scope *notificationJournalScope) keep(ctx context.Context, notification EsimNotification) error {
	if scope == nil {
		return errNotificationJournalUnavailable
	}
	if len(notification.raw) == 0 {
		return errors.New("esim: notification has no signed body to keep")
	}
	err := scope.journal.SaveESIMNotification(ctx, EsimNotificationRecord{
		EID:            scope.eid,
		DeviceID:       scope.deviceID,
		AIDHex:         scope.aidHex,
		SequenceNumber: notification.SequenceNumber,
		Event:          notification.Event,
		ICCID:          notification.ICCID,
		Address:        notification.Address,
		Raw:            notification.raw,
	})
	if err != nil && scope.logger != nil {
		scope.logger.Warn("eSIM notification could not be kept locally",
			"category", "esim", "event", "notification_journal_save_failed",
			"sequence", notification.SequenceNumber, "address", notification.Address, "error", err)
	}
	return err
}

func (scope *notificationJournalScope) attempt(ctx context.Context, sequenceNumber uint64, deliveryErr error) {
	if scope == nil {
		return
	}
	message := ""
	if deliveryErr != nil {
		message = deliveryErr.Error()
	}
	if err := scope.journal.RecordESIMNotificationAttempt(ctx, scope.eid, sequenceNumber, message, deliveryErr == nil); err != nil && scope.logger != nil {
		scope.logger.Warn("eSIM notification attempt could not be recorded",
			"category", "esim", "event", "notification_journal_attempt_failed",
			"sequence", sequenceNumber, "error", err)
	}
}

func (scope *notificationJournalScope) lookup(ctx context.Context, sequenceNumber uint64) (EsimNotificationRecord, bool) {
	if scope == nil {
		return EsimNotificationRecord{}, false
	}
	record, found, err := scope.journal.ESIMNotificationRecord(ctx, scope.eid, sequenceNumber)
	return record, err == nil && found
}

// holds reports whether the journal has this exact signed notification, so
// the eUICC's copy is no longer the only one. A sequence number whose stored
// body differs is not a copy of it.
func (scope *notificationJournalScope) holds(ctx context.Context, notification EsimNotification) bool {
	record, found := scope.lookup(ctx, notification.SequenceNumber)
	return found && len(record.Raw) > 0 && bytes.Equal(record.Raw, notification.raw)
}

func (scope *notificationJournalScope) warn(message string, args ...any) {
	if scope != nil && scope.logger != nil {
		scope.logger.Warn(message, args...)
	}
}

func (record EsimNotificationRecord) notification() EsimNotification {
	notification := EsimNotification{
		SequenceNumber: record.SequenceNumber,
		Event:          record.Event,
		ICCID:          record.ICCID,
		Address:        record.Address,
		AIDHex:         record.AIDHex,
		CanRetry:       len(record.Raw) > 0,
		raw:            append([]byte(nil), record.Raw...),
	}
	notification.applyRecord(record)
	return notification
}

// applyRecord copies what the journal knows about a notification's delivery.
func (notification *EsimNotification) applyRecord(record EsimNotificationRecord) {
	notification.Stored = true
	notification.Delivered = record.Delivered
	notification.Attempts = record.Attempts
	notification.LastError = record.LastError
	notification.DeliveredAt = nil
	if !record.DeliveredAt.IsZero() {
		deliveredAt := record.DeliveredAt
		notification.DeliveredAt = &deliveredAt
	}
}

// buildProfileNotificationConfigRequest asks for one profile's
// notificationConfigurationInfo: BF2D { A0 { 5A <ICCID> } 5C { 5A B6 } }.
// GetProfilesInfo leaves that field out unless the tag list names it.
func buildProfileNotificationConfigRequest(iccid string) ([]byte, error) {
	bcd, err := encodeICCID(strings.TrimSpace(iccid))
	if err != nil {
		return nil, err
	}
	return derConstruct(0xBF2D,
		derConstruct(0xA0, derEncode(0x5A, bcd)),
		derEncode(0x5C, []byte{0x5A, 0xB6}),
	), nil
}

// notificationEventSet reports whether a NotificationEvent bit string names
// the given operation. Bits 3 and 6 are the local and RPM delete events.
func notificationEventSet(bitString []byte, bits ...int) bool {
	if len(bitString) < 2 || bitString[0] > 7 {
		return false
	}
	bitCount := (len(bitString)-1)*8 - int(bitString[0])
	for _, bit := range bits {
		if bit < bitCount && bitString[1+bit/8]&(0x80>>uint(bit%8)) != 0 {
			return true
		}
	}
	return false
}

// parseDeleteNotificationReceivers returns the receivers the profile names
// for its delete notification. found is false when the response carries no
// ProfileInfo for this ICCID.
func parseDeleteNotificationReceivers(payload []byte, iccid string) (addresses []string, found bool, err error) {
	roots := derParse(payload)
	if len(roots) != 1 || roots[0].tag != 0xBF2D {
		return nil, false, fmt.Errorf("esim: unexpected GetProfilesInfo response %X", payload)
	}
	if result := derValue(roots[0].children, 0x81); len(result) == 1 {
		return nil, false, fmt.Errorf("esim: eUICC rejected GetProfilesInfo (result %d)", result[0])
	}
	iccid = strings.TrimSpace(iccid)
	for _, record := range derFindAll(roots, 0xE3) {
		if decodeICCID(derValue(record.children, 0x5A)) != iccid {
			continue
		}
		found = true
		seen := make(map[string]bool)
		for _, config := range derFindAll(record.children, 0xB6) {
			for _, entry := range config.children {
				event := derValue(entry.children, 0x03)
				if event == nil {
					event = derValue(entry.children, 0x80)
				}
				address := derValue(entry.children, 0x0C)
				if address == nil {
					address = derValue(entry.children, 0x81)
				}
				name := strings.TrimSpace(string(address))
				if name != "" && !seen[name] && notificationEventSet(event, 3, 6) {
					seen[name] = true
					addresses = append(addresses, name)
				}
			}
		}
		return addresses, true, nil
	}
	return nil, false, nil
}

func (channel *euiccChannel) deleteNotificationReceivers(ctx context.Context, iccid string) ([]string, bool, error) {
	request, err := buildProfileNotificationConfigRequest(iccid)
	if err != nil {
		return nil, false, err
	}
	payload, err := channel.es10(ctx, request)
	if err != nil {
		return nil, false, err
	}
	return parseDeleteNotificationReceivers(payload, iccid)
}

// probeNotificationReceiver checks that the SM-DP+ answers HTTPS at all. Any
// HTTP status proves DNS, routing and TLS work; only a transport failure
// counts as unreachable. Tests replace it.
var probeNotificationReceiver = func(ctx context.Context, address string) error {
	client, err := newES9PClient(ctx, address)
	if err != nil {
		return err
	}
	probeContext, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(probeContext, http.MethodGet, client.endpoint.String()+"/", nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "gsma-rsp-lpad")
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	return nil
}
