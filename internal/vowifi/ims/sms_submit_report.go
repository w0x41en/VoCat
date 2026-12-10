package ims

import (
	"context"
	"errors"
	"strings"
	"time"
)

// SMS-over-IP MO submission is two transactions deep (TS 24.341 5.3.1.2): the
// SIP 2xx only says the S-CSCF took the MESSAGE, and the SMSC's verdict comes
// back later as RP-ACK or RP-ERROR in a MESSAGE of its own. Ported from
// dev-legacy (deba5b2, c895d4e) so a refusal keeps its RP and TP causes.

// defaultSMSTR1M is the TS 24.011 TR1M bound on waiting for the RP report.
// It is a variable only so tests can shorten it.
var defaultSMSTR1M = 40 * time.Second

var ErrSMSSubmitReportTimeout = errors.New("ims: SMS submit report timed out")

type smsSubmitTransaction struct {
	callID  string
	reports chan rpMessage
}

func (session *Session) registerSMSSubmit(reference byte) (*smsSubmitTransaction, error) {
	transaction := &smsSubmitTransaction{reports: make(chan rpMessage, 1)}
	session.smsSubmitMu.Lock()
	defer session.smsSubmitMu.Unlock()
	if session.smsSubmit == nil {
		session.smsSubmit = make(map[byte]*smsSubmitTransaction)
	}
	if _, active := session.smsSubmit[reference]; active {
		return nil, errors.New("ims: duplicate RP message reference")
	}
	session.smsSubmit[reference] = transaction
	return transaction, nil
}

func (session *Session) bindSMSSubmitCallID(transaction *smsSubmitTransaction, callID string) {
	session.smsSubmitMu.Lock()
	transaction.callID = strings.TrimSpace(callID)
	session.smsSubmitMu.Unlock()
}

func (session *Session) unregisterSMSSubmit(reference byte, transaction *smsSubmitTransaction) {
	session.smsSubmitMu.Lock()
	if session.smsSubmit[reference] == transaction {
		delete(session.smsSubmit, reference)
	}
	session.smsSubmitMu.Unlock()
}

func (session *Session) rpReferenceActive(reference byte) bool {
	session.smsSubmitMu.Lock()
	defer session.smsSubmitMu.Unlock()
	_, active := session.smsSubmit[reference]
	return active
}

// queueSMSSubmitReport hands an RP-ACK or RP-ERROR to the submission waiting
// on its RP-Message-Reference. In-Reply-To must name the MESSAGE that carried
// the RP-DATA when both sides know it; a report that races ahead of the SIP 2xx
// is matched by reference alone.
func (session *Session) queueSMSSubmitReport(request *sipRequest, message rpMessage) bool {
	inReplyTo := strings.TrimSpace(request.value("In-Reply-To"))
	session.smsSubmitMu.Lock()
	defer session.smsSubmitMu.Unlock()
	transaction := session.smsSubmit[message.reference]
	if transaction == nil {
		return false
	}
	if inReplyTo != "" && transaction.callID != "" && transaction.callID != inReplyTo {
		return false
	}
	select {
	case transaction.reports <- message:
	default:
		// A retransmitted report keeps the first one decisive.
	}
	return true
}

func (session *Session) waitSMSSubmitReport(
	ctx context.Context,
	transaction *smsSubmitTransaction,
) (rpMessage, error) {
	timeout := session.smsTR1M
	if timeout <= 0 {
		timeout = defaultSMSTR1M
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var sessionDone <-chan struct{}
	if session.refreshContext != nil {
		sessionDone = session.refreshContext.Done()
	}
	select {
	case report := <-transaction.reports:
		return report, nil
	case <-ctx.Done():
		return rpMessage{}, ctx.Err()
	case <-sessionDone:
		return rpMessage{}, ErrSessionClosed
	case <-timer.C:
		return rpMessage{}, ErrSMSSubmitReportTimeout
	}
}

// parseRPReport decodes the network-to-MS RP-ACK (MTI 3) and RP-ERROR (MTI 5)
// of TS 24.011 7.3.3/7.3.4, including the optional RP-User-Data that carries
// the SMS-SUBMIT-REPORT TPDU.
func parseRPReport(data []byte, result rpMessage) (rpMessage, error) {
	switch result.messageType {
	case 3:
		return result, parseRPUserData(data, 2, &result)
	case 5:
		if len(data) < 4 {
			return result, errors.New("ims: RP-ERROR omitted cause")
		}
		causeLength := int(data[2])
		if causeLength == 0 || causeLength > len(data)-3 {
			return result, errors.New("ims: RP-ERROR cause length is invalid")
		}
		result.cause = data[3] & 0x7f
		return result, parseRPUserData(data, 3+causeLength, &result)
	}
	return result, nil
}

func parseRPUserData(data []byte, index int, result *rpMessage) error {
	if index == len(data) {
		return nil
	}
	if index < 0 || index+2 > len(data) || data[index] != 0x41 {
		return errors.New("ims: RPDU optional user-data IE is invalid")
	}
	length := int(data[index+1])
	index += 2
	if length == 0 || length != len(data)-index {
		return errors.New("ims: RPDU optional user-data length is invalid")
	}
	result.tpdu = append([]byte(nil), data[index:]...)
	return nil
}

// submitReportFailureCause returns the TP-FCS of an SMS-SUBMIT-REPORT carried
// in RP-ERROR user data, or zero when the TPDU is absent or of another type.
// Every assigned TP-FCS value has the top bit set (TS 23.040 9.2.3.22).
func submitReportFailureCause(tpdu []byte) byte {
	if len(tpdu) < 2 || tpdu[0]&0x03 != 0x01 || tpdu[1] < 0x80 {
		return 0
	}
	return tpdu[1]
}
