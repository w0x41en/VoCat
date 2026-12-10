package main

import (
	"context"
	"errors"

	"vocat/internal/device"
	"vocat/internal/store"
)

// esimNotificationJournal keeps the eUICC's signed notifications in vocat.db
// so a delete or install event can be re-sent after the card drops its copy.
type esimNotificationJournal struct {
	store *store.Store
}

func (journal esimNotificationJournal) SaveESIMNotification(ctx context.Context, record device.EsimNotificationRecord) error {
	return journal.store.SaveESIMNotification(ctx, store.ESIMNotification{
		EID:            record.EID,
		SequenceNumber: record.SequenceNumber,
		DeviceID:       record.DeviceID,
		AIDHex:         record.AIDHex,
		Event:          record.Event,
		ICCID:          record.ICCID,
		Address:        record.Address,
		Raw:            record.Raw,
	})
}

func (journal esimNotificationJournal) RecordESIMNotificationAttempt(ctx context.Context, eid string, sequenceNumber uint64, deliveryErr string, delivered bool) error {
	return journal.store.RecordESIMNotificationAttempt(ctx, eid, sequenceNumber, deliveryErr, delivered)
}

func (journal esimNotificationJournal) ESIMNotificationRecords(ctx context.Context, eid string) ([]device.EsimNotificationRecord, error) {
	values, err := journal.store.ESIMNotifications(ctx, eid)
	if err != nil {
		return nil, err
	}
	records := make([]device.EsimNotificationRecord, 0, len(values))
	for _, value := range values {
		records = append(records, esimNotificationRecord(value))
	}
	return records, nil
}

func (journal esimNotificationJournal) ESIMNotificationRecord(ctx context.Context, eid string, sequenceNumber uint64) (device.EsimNotificationRecord, bool, error) {
	value, err := journal.store.ESIMNotificationRecord(ctx, eid, sequenceNumber)
	if errors.Is(err, store.ErrNotFound) {
		return device.EsimNotificationRecord{}, false, nil
	}
	if err != nil {
		return device.EsimNotificationRecord{}, false, err
	}
	return esimNotificationRecord(value), true, nil
}

func esimNotificationRecord(value store.ESIMNotification) device.EsimNotificationRecord {
	return device.EsimNotificationRecord{
		EID:            value.EID,
		DeviceID:       value.DeviceID,
		AIDHex:         value.AIDHex,
		SequenceNumber: value.SequenceNumber,
		Event:          value.Event,
		ICCID:          value.ICCID,
		Address:        value.Address,
		Raw:            value.Raw,
		Attempts:       value.Attempts,
		LastError:      value.LastError,
		Delivered:      !value.DeliveredAt.IsZero(),
		DeliveredAt:    value.DeliveredAt,
	}
}
