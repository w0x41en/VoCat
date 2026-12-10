package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
