package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ESIMNotification is one signed eUICC notification kept locally until its
// receiver acknowledges it. EID plus sequence number identifies it: sequence
// numbers are allocated by the eUICC and are unique per chip.
type ESIMNotification struct {
	EID            string
	SequenceNumber uint64
	DeviceID       string
	AIDHex         string
	Event          string
	ICCID          string
	Address        string
	Raw            []byte
	Attempts       int
	LastError      string
	DeliveredAt    time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// SaveESIMNotification stores a notification the first time it is seen. The
// signed bytes of an existing row are never replaced; only where it was last
// seen (device and eUICC storage) is refreshed.
func (s *Store) SaveESIMNotification(ctx context.Context, value ESIMNotification) error {
	value.EID = strings.ToUpper(strings.TrimSpace(value.EID))
	value.Address = strings.TrimSpace(value.Address)
	if value.EID == "" || value.Address == "" || len(value.Raw) == 0 {
		return errors.New("eSIM notification EID, address, and signed body are required")
	}
	now := time.Now().UTC().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO esim_notifications (
			eid, sequence_number, device_id, aid_hex, event, iccid, address, raw,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(eid, sequence_number) DO UPDATE SET
			device_id = excluded.device_id,
			aid_hex = excluded.aid_hex,
			updated_at = excluded.updated_at
	`,
		value.EID,
		int64(value.SequenceNumber),
		strings.TrimSpace(value.DeviceID),
		strings.ToUpper(strings.TrimSpace(value.AIDHex)),
		value.Event,
		value.ICCID,
		value.Address,
		value.Raw,
		now,
		now,
	)
	if err != nil {
		return fmt.Errorf("save eSIM notification %d for EID %s: %w", value.SequenceNumber, value.EID, err)
	}
	return nil
}

// RecordESIMNotificationAttempt counts one delivery attempt. A delivered
// notification keeps its row (with delivered_at set) as a record of what was
// reported to the operator.
func (s *Store) RecordESIMNotificationAttempt(ctx context.Context, eid string, sequenceNumber uint64, deliveryErr string, delivered bool) error {
	now := time.Now().UTC().Unix()
	deliveredAt := int64(0)
	if delivered {
		deliveredAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE esim_notifications
		SET attempts = attempts + 1,
			last_error = ?,
			delivered_at = CASE WHEN ? > 0 THEN ? ELSE delivered_at END,
			updated_at = ?
		WHERE eid = ? AND sequence_number = ?
	`, deliveryErr, deliveredAt, deliveredAt, now, strings.ToUpper(strings.TrimSpace(eid)), int64(sequenceNumber))
	if err != nil {
		return fmt.Errorf("record eSIM notification %d attempt: %w", sequenceNumber, err)
	}
	return nil
}

// ESIMNotifications lists every stored notification of one eUICC, delivered
// or not, oldest first.
func (s *Store) ESIMNotifications(ctx context.Context, eid string) ([]ESIMNotification, error) {
	return s.queryESIMNotifications(ctx, `WHERE eid = ? ORDER BY sequence_number`, strings.ToUpper(strings.TrimSpace(eid)))
}

// AllESIMNotifications lists every stored notification of every eUICC, for
// export.
func (s *Store) AllESIMNotifications(ctx context.Context) ([]ESIMNotification, error) {
	return s.queryESIMNotifications(ctx, `ORDER BY eid, sequence_number`)
}

func (s *Store) queryESIMNotifications(ctx context.Context, where string, args ...any) ([]ESIMNotification, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT eid, sequence_number, device_id, aid_hex, event, iccid, address, raw,
			attempts, last_error, delivered_at, created_at, updated_at
		FROM esim_notifications `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list eSIM notifications: %w", err)
	}
	defer rows.Close()
	var values []ESIMNotification
	for rows.Next() {
		value, err := scanESIMNotification(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// ESIMNotificationRecord returns one stored notification, delivered or not.
func (s *Store) ESIMNotificationRecord(ctx context.Context, eid string, sequenceNumber uint64) (ESIMNotification, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT eid, sequence_number, device_id, aid_hex, event, iccid, address, raw,
			attempts, last_error, delivered_at, created_at, updated_at
		FROM esim_notifications
		WHERE eid = ? AND sequence_number = ?
	`, strings.ToUpper(strings.TrimSpace(eid)), int64(sequenceNumber))
	value, err := scanESIMNotification(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ESIMNotification{}, ErrNotFound
	}
	return value, err
}

func scanESIMNotification(row interface{ Scan(...any) error }) (ESIMNotification, error) {
	var value ESIMNotification
	var sequenceNumber, deliveredAt, createdAt, updatedAt int64
	if err := row.Scan(
		&value.EID,
		&sequenceNumber,
		&value.DeviceID,
		&value.AIDHex,
		&value.Event,
		&value.ICCID,
		&value.Address,
		&value.Raw,
		&value.Attempts,
		&value.LastError,
		&deliveredAt,
		&createdAt,
		&updatedAt,
	); err != nil {
		return ESIMNotification{}, err
	}
	value.SequenceNumber = uint64(sequenceNumber)
	if deliveredAt > 0 {
		value.DeliveredAt = time.Unix(deliveredAt, 0).UTC()
	}
	value.CreatedAt = time.Unix(createdAt, 0).UTC()
	value.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return value, nil
}
