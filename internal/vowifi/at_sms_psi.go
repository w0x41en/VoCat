package vowifi

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"vocat/internal/modem"
)

// ReadSMSCenterPSI reads record 1 of EF_PSISMSC (6FE5) under DF_TELECOM.
// It deliberately does not cache card data or alter the modem's radio mode.
func (adapter *atModemAdapter) ReadSMSCenterPSI(ctx context.Context, deviceID string) (string, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return "", errors.New("vocat: device ID is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Match AKA transaction lock order; CRSM must not interrupt APDU exchanges.
	adapter.apduMu.Lock()
	defer adapter.apduMu.Unlock()
	if locker, ok := adapter.executor.(EC20UICCLocker); ok {
		locker.LockUICC()
		defer locker.UnlockUICC()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return ReadSMSCenterPSIOverCRSM(ctx, deviceID, adapter.execute)
}

// ReadSMSCenterPSIOverCRSM reads EF_PSISMSC through AT+CRSM. EF_UST is read
// first: when it reads and lacks service 12 or 91 the card provisions no PSI
// and ErrSMSCenterPSINotProvisioned is returned without touching the file.
// A modem that cannot read EF_UST keeps reading the record as before.
func ReadSMSCenterPSIOverCRSM(
	ctx context.Context,
	deviceID string,
	execute func(context.Context, string, string) (modem.Response, error),
) (string, error) {
	if ust, err := execute(ctx, deviceID, `AT+CRSM=176,28472,0,0,0,,"3F007FFF"`); err == nil &&
		strings.TrimSpace(ust.Final) == "OK" {
		if table, dataErr := parseCRSMData(ust); dataErr == nil && len(table) > 0 &&
			(!usimServiceAvailable(table, 12) || !usimServiceAvailable(table, 91)) {
			return "", ErrSMSCenterPSINotProvisioned
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// MF/DF_TELECOM is the TS 31.102 location; the others are aliases some
	// card/firmware combinations expose the same file under (dev-legacy
	// 631d5f4). Card-side refusals fall through; transport errors stop.
	var failures []error
	for _, path := range smsCenterPSIPaths {
		uri, err := readSMSCenterPSIRecordAt(ctx, deviceID, path, execute)
		if err == nil {
			return uri, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		failures = append(failures, fmt.Errorf("path %s: %w", path, err))
		if errors.Is(err, errPSITransport) {
			break
		}
	}
	return "", errors.Join(failures...)
}

var smsCenterPSIPaths = []string{"3F007F10", "3F007FFF", "7F20"}

var errPSITransport = errors.New("vocat: SMS center PSI read failed")

func readSMSCenterPSIRecordAt(
	ctx context.Context,
	deviceID string,
	path string,
	execute func(context.Context, string, string) (modem.Response, error),
) (string, error) {
	response, err := execute(ctx, deviceID, `AT+CRSM=178,28645,1,4,0,,"`+path+`"`)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errPSITransport, err)
	}
	if strings.TrimSpace(response.Final) != "OK" {
		return "", errors.New("vocat: SMS center PSI read did not finish OK")
	}
	count := 0
	for _, line := range response.Lines {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "+CRSM:") {
			count++
		}
	}
	if count != 1 {
		return "", errors.New("vocat: SMS center PSI read requires exactly one CRSM response")
	}
	// Require completed data, not 9Fxx pending GET RESPONSE.
	fields := parseCSV(valueAfterATPrefix(response, "+CRSM:"))
	if len(fields) != 3 || fields[0] != "144" || fields[1] != "0" {
		return "", errors.New("vocat: SMS center PSI read requires a complete 9000 data response")
	}
	record, err := parseCRSMData(response)
	if err != nil {
		return "", err
	}
	return parseEC20SMSCenterPSIRecord(record)
}

// parseEC20SMSCenterPSIRecord accepts one primitive tag-80 URI followed only
// by optional FF record padding. Unknown tags, duplicate URIs, and embedded
// padding are not guessed around. URI routing semantics belong to the caller.
func parseEC20SMSCenterPSIRecord(record []byte) (string, error) {
	if len(record) < 2 || record[0] != 0x80 {
		return "", errors.New("vocat: SMS center PSI record has no URI TLV")
	}
	value, consumed, err := decodeBERTLVValue(record[1:])
	if err != nil || len(value) == 0 {
		return "", errors.New("vocat: SMS center PSI record has invalid URI length")
	}
	for _, b := range record[1+consumed:] {
		if b != 0xff {
			return "", errors.New("vocat: SMS center PSI record has ambiguous or unexpected trailing data")
		}
	}
	for _, b := range value {
		if b < 0x21 || b > 0x7e {
			return "", errors.New("vocat: SMS center PSI record URI is not visible ASCII")
		}
	}
	return string(value), nil
}

// usimServiceAvailable reports whether EF_UST marks a service number (1-based)
// as available.
func usimServiceAvailable(ust []byte, service int) bool {
	return service > 0 && (service-1)/8 < len(ust) && ust[(service-1)/8]&(1<<uint((service-1)%8)) != 0
}
