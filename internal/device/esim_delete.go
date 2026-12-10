package device

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

var (
	// These errors mirror the standardized SGP.22 DeleteProfileResponse values.
	// Keep them exported so the HTTP layer can return actionable API errors
	// instead of leaking raw BER-TLV response bytes to the UI.
	ErrESIMDeleteProfileNotFound    = errors.New("esim: profile was not found on the eUICC")
	ErrESIMDeleteProfileNotDisabled = errors.New("esim: the active profile cannot be deleted; enable another profile first")
	ErrESIMDeleteDisallowedByPolicy = errors.New("esim: profile deletion is not allowed by its policy")
	// ErrESIMDeleteNotificationPreflight means the profile was left installed
	// because its delete notification could not be shown to be deliverable.
	// The caller may repeat the delete with Force once the user accepts that
	// the notification will wait locally.
	ErrESIMDeleteNotificationPreflight = errors.New("esim: profile kept because its delete notification cannot be delivered now")
	// ErrESIMDeleteNotificationArchive means the profile was left installed
	// because VoCat could not show that it will be able to keep a local copy
	// of the delete notification. Force does not override it.
	ErrESIMDeleteNotificationArchive = errors.New("esim: profile kept because its delete notification could not be kept locally")
)

// Delete notification outcomes reported in EsimDeleteResult.Notification.
const (
	EsimDeleteNotificationNone      = "none"      // the profile configured no delete receiver
	EsimDeleteNotificationDelivered = "delivered" // the receiver acknowledged it
	EsimDeleteNotificationPending   = "pending"   // kept for a retry
)

// EsimDeleteOptions controls the delete transaction.
type EsimDeleteOptions struct {
	// Force skips the pre-delete reachability check of the notification
	// receiver. It never skips the local-copy checks: the notification is
	// still kept locally and on the eUICC.
	Force bool
}

// EsimDeleteResult reports storage reclaimed by a successful ES10c delete and
// what happened to the delete notification.
type EsimDeleteResult struct {
	SpaceDelta int64
	Warning    string
	// Notification is one of the EsimDeleteNotification* values.
	Notification string
	// NotificationStored reports that every new notification is in the local
	// journal, so a pending one survives the eUICC dropping its copy.
	NotificationStored bool
}

func buildDeleteProfileRequest(iccid string) ([]byte, error) {
	bcd, err := encodeICCID(strings.TrimSpace(iccid))
	if err != nil {
		return nil, err
	}
	// SGP.22 ES10c DeleteProfileRequest: BF33 { 5A <ICCID BCD> }.
	return derConstruct(0xBF33, derEncode(0x5A, bcd)), nil
}

func deleteProfileResult(payload []byte) (byte, bool) {
	nodes := derParse(payload)
	if len(nodes) != 1 || nodes[0].tag != 0xBF33 {
		return 0, false
	}
	result := derFindValue(payload, 0x80)
	if len(result) != 1 {
		return 0, false
	}
	return result[0], true
}

func deleteProfileResponseError(result byte, payload []byte) error {
	raw := strings.ToUpper(hex.EncodeToString(payload))
	switch result {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w (result=0x%02X, raw %s)", ErrESIMDeleteProfileNotFound, result, raw)
	case 2:
		return fmt.Errorf("%w (result=0x%02X, raw %s)", ErrESIMDeleteProfileNotDisabled, result, raw)
	case 3:
		return fmt.Errorf("%w (result=0x%02X, raw %s)", ErrESIMDeleteDisallowedByPolicy, result, raw)
	default:
		return fmt.Errorf("esim: eUICC rejected DeleteProfile, result=0x%02X (raw %s)", result, raw)
	}
}

// ESIMDeleteProfile removes one installed, disabled profile through ES10c
// without forcing past an unreachable notification receiver.
func (manager *Manager) ESIMDeleteProfile(ctx context.Context, id, iccid, aidHex string) (*EsimDeleteResult, error) {
	return manager.ESIMDeleteProfileWithOptions(ctx, id, iccid, aidHex, EsimDeleteOptions{})
}

// ESIMDeleteProfileWithOptions removes one installed, disabled profile.
//
// The eUICC signs the delete notification only as part of DeleteProfile, so
// it cannot be sent or saved before the profile is gone. Two things are
// checked first. The local copy, always: the journal must be bound to the
// EID, and every notification already on the card must be read and saved,
// which proves RetrieveNotificationsList and the journal both work (with
// none on the card, an unfiltered RetrieveNotificationsList must succeed).
// Then, unless Force is set, the receiver's reachability: older
// notifications to the same SM-DP+ are flushed (they must arrive first
// anyway), and when there are none the SM-DP+ is probed over HTTPS. After
// the delete the new notification is saved in the journal before it is
// sent, and the card's copy is removed only once both are done.
func (manager *Manager) ESIMDeleteProfileWithOptions(ctx context.Context, id, iccid, aidHex string, options EsimDeleteOptions) (*EsimDeleteResult, error) {
	iccid = strings.TrimSpace(iccid)
	request, err := buildDeleteProfileRequest(iccid)
	if err != nil {
		return nil, err
	}
	manager.lockESIM()
	defer manager.unlockESIM()
	if err := manager.waitForESIMRecovery(ctx, id); err != nil {
		return nil, err
	}
	channel, err := manager.openEuiccAID(ctx, id, targetEuiccAID(aidHex))
	if err != nil {
		return nil, err
	}
	defer channel.close(context.Background())
	return manager.deleteProfileOnChannel(ctx, channel, id, iccid, aidHex, request, options)
}

func (manager *Manager) deleteProfileOnChannel(
	ctx context.Context,
	channel *euiccChannel,
	id, iccid, aidHex string,
	request []byte,
	options EsimDeleteOptions,
) (*EsimDeleteResult, error) {
	var warnings []string
	if err := manager.bindNotificationJournal(ctx, channel, id, aidHex); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrESIMDeleteNotificationArchive, err)
	}
	watermark, err := channel.checkNotificationArchive(ctx)
	if err != nil {
		return nil, err
	}

	receivers, found, receiversErr := channel.deleteNotificationReceivers(ctx, iccid)
	if receiversErr == nil && !found {
		// Some cards answer a filtered GetProfilesInfo with an empty list. Only
		// the unfiltered list can tell a missing profile from that quirk.
		if !channel.profileListed(ctx, iccid) {
			return nil, fmt.Errorf("%w (ICCID %s)", ErrESIMDeleteProfileNotFound, iccid)
		}
		receiversErr = errors.New("eUICC did not return the profile's notification configuration")
	}
	if receiversErr != nil && !options.Force {
		return nil, fmt.Errorf("%w: could not read the profile's notification receivers: %v",
			ErrESIMDeleteNotificationPreflight, receiversErr)
	}
	receiverSet := make(map[string]bool, len(receivers))
	for _, receiver := range receivers {
		receiverSet[receiver] = true
	}
	if !options.Force {
		if err := manager.checkDeleteNotificationReceivers(ctx, channel, receivers); err != nil {
			return nil, err
		}
	}

	freeBefore, beforeKnown := 0, false
	if info2, infoErr := channel.getEUICCInfo2(ctx); infoErr == nil {
		freeBefore, beforeKnown = euiccFreeNVRAM(info2)
	}

	// DeleteProfile is non-idempotent. Once submitted, finish reading the card's
	// result even if the browser request is cancelled.
	commitContext, cancelCommit := context.WithTimeout(context.WithoutCancel(ctx), csimAPDUTimeout)
	payload, err := channel.es10(commitContext, request)
	cancelCommit()
	if err != nil {
		return nil, err
	}
	result, ok := deleteProfileResult(payload)
	if !ok {
		return nil, fmt.Errorf("esim: unexpected DeleteProfile response %s", strings.ToUpper(hex.EncodeToString(payload)))
	}
	if err := deleteProfileResponseError(result, payload); err != nil {
		return nil, err
	}
	manager.removeCachedProfile(id, iccid)

	deleted := &EsimDeleteResult{}
	if info2, infoErr := channel.getEUICCInfo2(ctx); infoErr == nil {
		if freeAfter, afterKnown := euiccFreeNVRAM(info2); beforeKnown && afterKnown && freeAfter >= freeBefore {
			deleted.SpaceDelta = int64(freeAfter - freeBefore)
		}
	} else {
		warnings = append(warnings, "Profile 已删除，但无法读取释放的存储空间")
	}

	// The profile is gone; from here on nothing may fail the request. Older
	// notifications to the same receivers are included so they keep their
	// order ahead of the delete event.
	isNew := func(notification EsimNotification) bool {
		return notification.SequenceNumber > watermark
	}
	notifyContext, cancelNotify := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	outcomes, notifyErr := channel.deliverNotificationsWhere(notifyContext, func(notification EsimNotification) bool {
		return isNew(notification) || receiverSet[notification.Address]
	})
	cancelNotify()
	deleted.Notification, deleted.NotificationStored = EsimDeleteNotificationNone, true
	delivered := true
	for _, outcome := range outcomes {
		if !isNew(outcome.Notification) {
			continue
		}
		deleted.Notification = EsimDeleteNotificationDelivered
		delivered = delivered && outcome.Err == nil
		deleted.NotificationStored = deleted.NotificationStored && outcome.Stored
		if outcome.Err != nil {
			manager.logESIMNotification(slog.LevelWarn, "eSIM delete notification not delivered",
				"event", "delete_notification_pending", "device_id", id,
				"iccid_last4", iccidLast4(iccid), "sequence", outcome.Notification.SequenceNumber,
				"address", outcome.Notification.Address, "stored", outcome.Stored, "error", outcome.Err)
		}
	}
	switch {
	case notifyErr != nil:
		// The card could not even list its notifications; the delete event is
		// still retained on the eUICC.
		deleted.Notification, deleted.NotificationStored = EsimDeleteNotificationPending, false
		warnings = append(warnings, "Profile 已删除，但无法读取 eUICC 通知列表；删除通知仍保留在 eUICC 中，请稍后在通知列表中重发")
	case len(receivers) > 0 && deleted.Notification == EsimDeleteNotificationNone:
		warnings = append(warnings, "Profile 已删除，但 eUICC 没有生成删除通知")
	case delivered && !deleted.NotificationStored:
		warnings = append(warnings, "Profile 已删除，删除通知已送达运营商，但未能保存到本地；通知副本仍保留在 eUICC 中")
	case !delivered && deleted.NotificationStored:
		deleted.Notification = EsimDeleteNotificationPending
		warnings = append(warnings, "Profile 已删除，但删除通知未送达运营商；通知已保存在本地，可在通知列表中重发")
	case !delivered:
		deleted.Notification = EsimDeleteNotificationPending
		warnings = append(warnings, "Profile 已删除，但删除通知未送达运营商，且未能保存到本地；通知仍保留在 eUICC 中，请尽快在通知列表中重发")
	}
	deleted.Warning = strings.Join(warnings, "；")
	return deleted, nil
}

// checkNotificationArchive proves, before a delete, that the delete
// notification it creates can be copied off the card: every notification the
// card holds now is read and saved, or with none, an unfiltered
// RetrieveNotificationsList must succeed. It returns the highest sequence
// number on the card, which marks where the delete's notifications start.
func (channel *euiccChannel) checkNotificationArchive(ctx context.Context) (uint64, error) {
	listed, err := channel.listNotifications(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: could not list the eUICC's notifications: %v", ErrESIMDeleteNotificationArchive, err)
	}
	var watermark uint64
	for _, notification := range listed {
		watermark = max(watermark, notification.SequenceNumber)
	}
	if len(listed) == 0 {
		if _, err := channel.retrieveNotifications(ctx, nil); err != nil {
			return 0, fmt.Errorf("%w: the eUICC cannot return signed notifications: %v", ErrESIMDeleteNotificationArchive, err)
		}
		return watermark, nil
	}
	if _, err := channel.archiveNotifications(ctx, listed); err != nil {
		return 0, fmt.Errorf("%w: notifications already on the eUICC could not be kept locally: %v", ErrESIMDeleteNotificationArchive, err)
	}
	return watermark, nil
}

// profileListed reports whether the unfiltered GetProfilesInfo lists iccid.
// A read failure counts as listed so the caller never reports a profile
// missing without evidence.
func (channel *euiccChannel) profileListed(ctx context.Context, iccid string) bool {
	payload, err := channel.es10(ctx, []byte{0xBF, 0x2D, 0x00})
	if err != nil {
		return true
	}
	for _, profile := range parseProfilesInfo(payload) {
		if profile.ICCID == iccid {
			return true
		}
	}
	return false
}

// checkDeleteNotificationReceivers proves each receiver can be reached right
// now: an acknowledged older notification is proof, otherwise an HTTPS probe.
// An older notification that fails blocks the delete too, because the new
// delete event would have to wait behind it.
func (manager *Manager) checkDeleteNotificationReceivers(ctx context.Context, channel *euiccChannel, receivers []string) error {
	if len(receivers) == 0 {
		return nil
	}
	checkContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	receiverSet := make(map[string]bool, len(receivers))
	for _, receiver := range receivers {
		receiverSet[receiver] = true
	}
	outcomes, err := channel.deliverNotificationsWhere(checkContext, func(notification EsimNotification) bool {
		return receiverSet[notification.Address]
	})
	if err != nil {
		return fmt.Errorf("%w: could not read retained notifications: %v", ErrESIMDeleteNotificationPreflight, err)
	}
	acknowledged := make(map[string]bool)
	for _, outcome := range outcomes {
		if outcome.Err != nil {
			return fmt.Errorf("%w: an earlier notification to %s failed: %v",
				ErrESIMDeleteNotificationPreflight, outcome.Notification.Address, outcome.Err)
		}
		acknowledged[outcome.Notification.Address] = true
	}
	for _, receiver := range receivers {
		if acknowledged[receiver] {
			continue
		}
		if err := probeNotificationReceiver(checkContext, receiver); err != nil {
			return fmt.Errorf("%w: SM-DP+ %s is unreachable: %v", ErrESIMDeleteNotificationPreflight, receiver, err)
		}
	}
	return nil
}

func iccidLast4(iccid string) string {
	iccid = strings.TrimSpace(iccid)
	if len(iccid) <= 4 {
		return iccid
	}
	return iccid[len(iccid)-4:]
}
