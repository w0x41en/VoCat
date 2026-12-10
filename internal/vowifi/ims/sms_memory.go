package ims

import (
	"context"
	"fmt"

	"vocat/internal/vowifi"
)

// NotifySMSMemoryAvailable sends the TS 24.011 RP-SMMA "memory available"
// notice to the card's SM-SC PSI and waits for its RP-ACK. The IP-SM-GW turns
// it into Ready-for-SM, which clears the HLR/HSS not-reachable flag and alerts
// every service centre holding messages for the subscriber. Some cores (e.g.
// Vodafone UK 234-15) never raise that alert on registration alone. Ported
// from dev-legacy 2c4696c. Without a usable card PSI it goes to the numeric
// service centre, as on 2026-10-08, rather than being skipped.
func (session *Session) NotifySMSMemoryAvailable(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	session.mu.Lock()
	ready := !session.closed && session.evidence.Registered && session.smsCapabilityReady()
	session.mu.Unlock()
	if !ready {
		return vowifi.ErrSMSNotReady
	}
	smsc, _, err := session.resolveSMSCenter(ctx)
	if err != nil {
		return err
	}
	if _, err := encodeRPAddress(smsc); err != nil {
		return err
	}
	target, source, err := session.smsMemoryTarget(ctx, smsc)
	if err != nil {
		return err
	}
	reference := session.allocateRPReference()
	transaction, err := session.registerSMSSubmit(reference)
	if err != nil {
		return err
	}
	defer session.unregisterSMSSubmit(reference, transaction)
	response, err := session.sendSIPMessage(ctx, target, buildRPSMMA(reference), "")
	if err != nil {
		return err
	}
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	if logger := session.imsLogger(); logger != nil {
		logger.Info("IMS SMS memory-available notice attempt",
			"category", "sms", "event", "ims_sms_memory_notice_attempt",
			"device_id", session.request.DeviceID,
			"target", target, "target_source", source, "sip_status", status)
	}
	if status < 200 || status >= 300 {
		if response == nil {
			return fmt.Errorf("%w: %w: missing SIP response", vowifi.ErrSMSMemoryNoticeRefused, ErrSMSRejected)
		}
		return fmt.Errorf("%w: %w: SIP %d (%s)", vowifi.ErrSMSMemoryNoticeRefused, ErrSMSRejected, status, source)
	}
	session.bindSMSSubmitCallID(transaction, response.value("Call-ID"))
	report, err := session.waitSMSSubmitReport(ctx, transaction)
	if err != nil {
		return err
	}
	if report.messageType == 5 {
		return fmt.Errorf("%w: %w: RP-ERROR cause %d (%s)", vowifi.ErrSMSMemoryNoticeRefused, ErrSMSRejected, report.cause, source)
	}
	return nil
}

// buildRPSMMA is the MS-to-network RP-SMMA of TS 24.011 7.3.2.
func buildRPSMMA(reference byte) []byte {
	return []byte{0x06, reference}
}
