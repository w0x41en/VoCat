package ike

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	// errIKERekeyTemporary is the peer asking to retry the IKE SA rekey later.
	errIKERekeyTemporary = errors.New("ike: peer answered the IKE SA rekey with TEMPORARY_FAILURE")
	// errIKERekeyRefused is a peer that will not rekey the IKE SA. The SA in
	// use is unaffected, so this is not a reason to tear the tunnel down.
	errIKERekeyRefused = errors.New("ike: peer refused the IKE SA rekey")
)

// isIKERekeyRequest reports whether a CREATE_CHILD_SA request without
// REKEY_SA proposes a new IKE SA, which is how an IKE SA is rekeyed (RFC 7296
// Section 1.3.2).
func isIKERekeyRequest(request []payload) bool {
	saPayload, err := onePayload(request, payloadSA)
	if err != nil {
		return false
	}
	offers, err := parseProposals(saPayload.Body)
	return err == nil && len(offers) > 0 && offers[0].Protocol == protocolIKE
}

// rekeyIKE replaces the IKE SA with a new one this end initiates, moves the
// CHILD_SA onto it, and deletes the old IKE SA.
func (manager *childSAManager) rekeyIKE(ctx context.Context) error {
	manager.mu.Lock()
	if manager.rekeying {
		manager.mu.Unlock()
		return errChildRekeyInProgress
	}
	manager.rekeying = true
	manager.mu.Unlock()
	defer manager.finishRekey()

	_, _, group := manager.ikeParameters()
	next, err := manager.createIKESA(ctx, group)
	var pfs pfsRequiredError
	if errors.As(err, &pfs) {
		next, err = manager.createIKESA(ctx, pfs.group)
	}
	if err != nil {
		return err
	}
	old := manager.relay.installIKESA(next)
	manager.setIKEParameters(next)
	// RFC 7296 Section 2.18: the initiator of the rekey deletes the old SA,
	// on the old SA. The CHILD_SA has moved and survives it.
	_, deleteErr := manager.relay.requestOn(ctx, old, exchangeInformational, []payload{{
		Type: payloadDelete,
		Body: []byte{protocolIKE, 0, 0, 0},
	}})
	manager.relay.retireIKESA(old)
	attributes := []any{
		"event", "ike_sa_rekeyed",
		"initiator", "local",
		"dh_group", next.suite.DHID,
	}
	if deleteErr != nil {
		// The new SA is established and in use; a lost DELETE only leaves the
		// old SA for the peer to expire.
		attributes = append(attributes, "old_sa_delete_error", deleteErr.Error())
	}
	manager.log("VoWiFi IKE SA rekeyed", attributes...)
	return nil
}

// createIKESA runs the CREATE_CHILD_SA exchange that rekeys the IKE SA.
func (manager *childSAManager) createIKESA(ctx context.Context, group uint16) (*ikeSA, error) {
	oldSuite, oldSKd, _ := manager.ikeParameters()
	var spi [8]byte
	if err := fillNonzero(manager.random, spi[:]); err != nil {
		return nil, err
	}
	nonce := make([]byte, rekeyNonceLength)
	if _, err := io.ReadFull(manager.random, nonce); err != nil {
		return nil, fmt.Errorf("ike: generate IKE SA rekey nonce: %w", err)
	}
	dh, err := newDHExchange(group, manager.random)
	if err != nil {
		return nil, err
	}
	// Offer the suite in use: the ePDG chose it once already.
	saBody, err := marshalProposals([]proposal{{
		Number:     1,
		Protocol:   protocolIKE,
		SPI:        spi[:],
		Transforms: ikeSuiteTransforms(oldSuite, group),
	}})
	if err != nil {
		return nil, err
	}
	response, err := manager.relay.request(ctx, exchangeCreateChildSA, []payload{
		{Type: payloadSA, Body: saBody},
		{Type: payloadNonce, Body: nonce},
		{Type: payloadKE, Body: keyExchangeBody(group, dh.Public)},
	})
	if err != nil {
		return nil, fmt.Errorf("ike: IKE SA rekey exchange: %w", err)
	}
	if err := ikeRekeyRefusal(response, group); err != nil {
		return nil, err
	}
	saPayload, err := onePayload(response, payloadSA)
	if err != nil {
		return nil, fmt.Errorf("ike: IKE SA rekey response: %w", err)
	}
	selected, err := parseProposals(saPayload.Body)
	if err != nil || len(selected) != 1 || selected[0].Protocol != protocolIKE || len(selected[0].SPI) != 8 {
		return nil, errors.New("ike: IKE SA rekey response did not select exactly one IKE proposal")
	}
	var peerSPI [8]byte
	copy(peerSPI[:], selected[0].SPI)
	if peerSPI == [8]byte{} {
		return nil, errors.New("ike: IKE SA rekey response has a zero SPI")
	}
	suite, err := parseIKESuite(proposal{Protocol: protocolIKE, Transforms: selected[0].Transforms})
	if err != nil {
		return nil, err
	}
	if suite != oldSuite && suite != withDH(oldSuite, group) {
		return nil, errors.New("ike: IKE SA rekey selected a suite that was not offered")
	}
	responderNonce, err := onePayload(response, payloadNonce)
	if err != nil || len(responderNonce.Body) < 16 || len(responderNonce.Body) > 256 {
		return nil, errors.New("ike: IKE SA rekey response nonce is missing or malformed")
	}
	ke, err := onePayload(response, payloadKE)
	if err != nil || len(ke.Body) < 4 || binary.BigEndian.Uint16(ke.Body[0:2]) != group {
		return nil, errors.New("ike: IKE SA rekey response KE is missing or has another group")
	}
	shared, err := dh.shared(ke.Body[4:])
	if err != nil {
		return nil, err
	}
	keys, err := deriveRekeyedIKEKeys(oldSuite, oldSKd, suite, shared, nonce, responderNonce.Body, spi, peerSPI)
	if err != nil {
		return nil, err
	}
	return &ikeSA{suite: suite, keys: keys, spii: spi, spir: peerSPI, originalInitiator: true}, nil
}

func ikeRekeyRefusal(response []payload, offeredGroup uint16) error {
	for _, item := range payloadsOfType(response, payloadNotify) {
		kind, data, err := parseNotify(item)
		if err != nil || kind >= 16384 {
			continue
		}
		switch kind {
		case notifyInvalidKE:
			if len(data) >= 2 {
				wanted := binary.BigEndian.Uint16(data[0:2])
				if wanted != offeredGroup && (wanted == dhMODP1024 || wanted == dhMODP2048) {
					return pfsRequiredError{group: wanted, cause: ikeNotifyName(kind)}
				}
			}
		case notifyTemporaryFailure:
			return errIKERekeyTemporary
		}
		return fmt.Errorf("%w with %s", errIKERekeyRefused, ikeNotifyName(kind))
	}
	return nil
}

// peerRekeyIKE answers an IKE SA rekey the ePDG started. The new SA takes
// over only once the response is on the wire, so the response itself still
// goes out under the old SA.
func (manager *childSAManager) peerRekeyIKE(request []payload) ([]payload, func()) {
	temporary := []payload{makeNotify(notifyTemporaryFailure, nil)}
	manager.mu.Lock()
	if manager.rekeying {
		manager.mu.Unlock()
		return temporary, nil
	}
	manager.rekeying = true
	manager.mu.Unlock()
	// An exchange this end started on the old SA must finish first, or its
	// response could arrive on an SA that no longer carries requests.
	if manager.relay.requestPending() {
		manager.finishRekey()
		return temporary, nil
	}
	response, next, err := manager.answerIKERekey(request)
	if err != nil {
		manager.finishRekey()
		manager.log("VoWiFi peer IKE SA rekey refused",
			"event", "ike_peer_ike_sa_rekey_refused",
			"error", err.Error(),
		)
		return response, nil
	}
	return response, func() {
		manager.relay.installIKESA(next)
		manager.setIKEParameters(next)
		manager.finishRekey()
		manager.log("VoWiFi IKE SA rekeyed",
			"event", "ike_sa_rekeyed",
			"initiator", "peer",
			"dh_group", next.suite.DHID,
		)
	}
}

func (manager *childSAManager) answerIKERekey(request []payload) ([]payload, *ikeSA, error) {
	noProposal := []payload{makeNotify(notifyNoProposal, nil)}
	saPayload, err := onePayload(request, payloadSA)
	if err != nil {
		return noProposal, nil, err
	}
	offers, err := parseProposals(saPayload.Body)
	if err != nil {
		return noProposal, nil, err
	}
	initiatorNonce, err := onePayload(request, payloadNonce)
	if err != nil || len(initiatorNonce.Body) < 16 || len(initiatorNonce.Body) > 256 {
		return noProposal, nil, errors.New("ike: peer IKE SA rekey nonce is missing or malformed")
	}
	ke, err := onePayload(request, payloadKE)
	if err != nil || len(ke.Body) < 4 {
		return []payload{makeNotify(notifyInvalidSyntax, nil)}, nil, errors.New("ike: peer IKE SA rekey has no KE payload")
	}
	keGroup := binary.BigEndian.Uint16(ke.Body[0:2])
	oldSuite, oldSKd, _ := manager.ikeParameters()
	chosen, peerSPI, suite, ok := chooseIKEProposal(offers, keGroup, oldSuite)
	if !ok {
		if wanted, offered := offeredSupportedGroup(offers, oldSuite); offered && wanted != keGroup {
			var data [2]byte
			binary.BigEndian.PutUint16(data[:], wanted)
			return []payload{makeNotify(notifyInvalidKE, data[:])}, nil, fmt.Errorf("ike: peer IKE SA rekey KE uses group %d", keGroup)
		}
		return noProposal, nil, errors.New("ike: no offered IKE proposal is acceptable")
	}
	var spi [8]byte
	if err := fillNonzero(manager.random, spi[:]); err != nil {
		return noProposal, nil, err
	}
	nonce := make([]byte, rekeyNonceLength)
	if _, err := io.ReadFull(manager.random, nonce); err != nil {
		return noProposal, nil, err
	}
	dh, err := newDHExchange(keGroup, manager.random)
	if err != nil {
		return noProposal, nil, err
	}
	shared, err := dh.shared(ke.Body[4:])
	if err != nil {
		return noProposal, nil, err
	}
	// The peer initiated the rekey, so its SPI and nonce come first, and it
	// is the original initiator of the new SA.
	keys, err := deriveRekeyedIKEKeys(oldSuite, oldSKd, suite, shared, initiatorNonce.Body, nonce, peerSPI, spi)
	if err != nil {
		return noProposal, nil, err
	}
	saBody, err := marshalProposals([]proposal{{
		Number:     chosen.Number,
		Protocol:   protocolIKE,
		SPI:        spi[:],
		Transforms: chosen.Transforms,
	}})
	if err != nil {
		return noProposal, nil, err
	}
	response := []payload{
		{Type: payloadSA, Body: saBody},
		{Type: payloadNonce, Body: nonce},
		{Type: payloadKE, Body: keyExchangeBody(keGroup, dh.Public)},
	}
	return response, &ikeSA{suite: suite, keys: keys, spii: peerSPI, spir: spi, originalInitiator: false}, nil
}

// chooseIKEProposal picks an offered IKE proposal this end implements, using
// the KE group, that is no weaker than the IKE SA in use: an IKE SA rekey
// must not become a way to fall back to SHA-1.
func chooseIKEProposal(offers []proposal, keGroup uint16, current negotiatedSuite) (proposal, [8]byte, negotiatedSuite, bool) {
	for _, offer := range offers {
		if offer.Protocol != protocolIKE || len(offer.SPI) != 8 {
			continue
		}
		var peerSPI [8]byte
		copy(peerSPI[:], offer.SPI)
		if peerSPI == [8]byte{} {
			continue
		}
		suite := negotiatedSuite{DHID: keGroup}
		found := map[uint8]bool{}
		for _, candidate := range offer.Transforms {
			switch candidate.Type {
			case transformEncryption:
				if candidate.ID == encryptionAESCBC && (candidate.KeyLength == 128 || candidate.KeyLength == 256) &&
					(!found[transformEncryption] || candidate.KeyLength == current.EncryptionBits) {
					suite.EncryptionID, suite.EncryptionBits = candidate.ID, candidate.KeyLength
					found[transformEncryption] = true
				}
			case transformPRF:
				if acceptableHash(candidate.ID == prfHMACSHA256, candidate.ID == prfHMACSHA1, current.PRFID == prfHMACSHA256) &&
					(!found[transformPRF] || candidate.ID == current.PRFID) {
					suite.PRFID = candidate.ID
					found[transformPRF] = true
				}
			case transformIntegrity:
				if acceptableHash(candidate.ID == integrityHMACSHA256_128, candidate.ID == integrityHMACSHA1_96, current.IntegrityID == integrityHMACSHA256_128) &&
					(!found[transformIntegrity] || candidate.ID == current.IntegrityID) {
					suite.IntegrityID = candidate.ID
					found[transformIntegrity] = true
				}
			case transformDH:
				if candidate.ID == keGroup && (keGroup == dhMODP1024 || keGroup == dhMODP2048) {
					found[transformDH] = true
				}
			}
		}
		if !found[transformEncryption] || !found[transformPRF] || !found[transformIntegrity] || !found[transformDH] {
			continue
		}
		chosen := proposal{Number: offer.Number, Protocol: protocolIKE, Transforms: ikeSuiteTransforms(suite, keGroup)}
		return chosen, peerSPI, suite, true
	}
	return proposal{}, [8]byte{}, negotiatedSuite{}, false
}

// acceptableHash allows SHA-1 only when the SA being replaced already used it.
func acceptableHash(isSHA256, isSHA1, currentIsSHA256 bool) bool {
	return isSHA256 || (isSHA1 && !currentIsSHA256)
}

// offeredSupportedGroup returns a DH group the peer offered and this end
// implements, for an INVALID_KE_PAYLOAD that tells it which KE to send.
func offeredSupportedGroup(offers []proposal, current negotiatedSuite) (uint16, bool) {
	fallback, found := uint16(0), false
	for _, offer := range offers {
		if offer.Protocol != protocolIKE {
			continue
		}
		for _, candidate := range offer.Transforms {
			if candidate.Type != transformDH || (candidate.ID != dhMODP1024 && candidate.ID != dhMODP2048) {
				continue
			}
			if candidate.ID == current.DHID {
				return candidate.ID, true
			}
			if !found {
				fallback, found = candidate.ID, true
			}
		}
	}
	return fallback, found
}

func ikeSuiteTransforms(suite negotiatedSuite, group uint16) []transform {
	return []transform{
		{Type: transformEncryption, ID: suite.EncryptionID, KeyLength: suite.EncryptionBits},
		{Type: transformPRF, ID: suite.PRFID},
		{Type: transformIntegrity, ID: suite.IntegrityID},
		{Type: transformDH, ID: group},
	}
}

func withDH(suite negotiatedSuite, group uint16) negotiatedSuite {
	suite.DHID = group
	return suite
}

// setIKEParameters points later CHILD_SA key derivation at a new IKE SA.
func (manager *childSAManager) setIKEParameters(sa *ikeSA) {
	manager.mu.Lock()
	manager.suite = sa.suite
	manager.skd = append([]byte(nil), sa.keys.SKd...)
	manager.dhGroup = sa.suite.DHID
	manager.mu.Unlock()
}
