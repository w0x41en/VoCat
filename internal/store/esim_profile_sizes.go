package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ESIMProfileSize is the eUICC storage one profile took when it was installed.
// Measured is true when Bytes is the drop in free NVRAM across the install, and
// false when the card's free NVRAM was unreadable and Bytes is the size of the
// encrypted package instead (an overestimate).
type ESIMProfileSize struct {
	EID       string
	ICCID     string
	Bytes     int64
	Measured  bool
	CreatedAt time.Time
}

// SaveESIMProfileSize records the size of a profile just installed, replacing
// any earlier record for the same profile (a re-download of the same ICCID).
func (s *Store) SaveESIMProfileSize(ctx context.Context, value ESIMProfileSize) error {
	value.EID = strings.ToUpper(strings.TrimSpace(value.EID))
	value.ICCID = strings.TrimSpace(value.ICCID)
	if value.EID == "" || value.ICCID == "" || value.Bytes <= 0 {
		return errors.New("eSIM profile size needs an EID, an ICCID, and a positive size")
	}
	measured := 0
	if value.Measured {
		measured = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO esim_profile_sizes (eid, iccid, bytes, measured, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(eid, iccid) DO UPDATE SET
			bytes = excluded.bytes,
			measured = excluded.measured,
			created_at = excluded.created_at
	`, value.EID, value.ICCID, value.Bytes, measured, time.Now().UTC().Unix())
	if err != nil {
		return fmt.Errorf("save eSIM profile size for %s on EID %s: %w", value.ICCID, value.EID, err)
	}
	return nil
}

// DeleteESIMProfileSize forgets a deleted profile. ICCIDs are globally unique,
// so the EID is not needed to find the row.
func (s *Store) DeleteESIMProfileSize(ctx context.Context, iccid string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM esim_profile_sizes WHERE iccid = ?`, strings.TrimSpace(iccid)); err != nil {
		return fmt.Errorf("delete eSIM profile size for %s: %w", iccid, err)
	}
	return nil
}

// ESIMProfileSizes lists every recorded profile size.
func (s *Store) ESIMProfileSizes(ctx context.Context) ([]ESIMProfileSize, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT eid, iccid, bytes, measured, created_at
		FROM esim_profile_sizes ORDER BY eid, iccid`)
	if err != nil {
		return nil, fmt.Errorf("list eSIM profile sizes: %w", err)
	}
	defer rows.Close()
	var values []ESIMProfileSize
	for rows.Next() {
		var value ESIMProfileSize
		var measured int
		var createdAt int64
		if err := rows.Scan(&value.EID, &value.ICCID, &value.Bytes, &measured, &createdAt); err != nil {
			return nil, fmt.Errorf("scan eSIM profile size: %w", err)
		}
		value.Measured = measured != 0
		value.CreatedAt = time.Unix(createdAt, 0).UTC()
		values = append(values, value)
	}
	return values, rows.Err()
}
