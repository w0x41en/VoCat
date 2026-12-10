package ike

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

const (
	notifyTSUnacceptable   = 38
	notifyTemporaryFailure = 43
	notifyChildSANotFound  = 44
	notifyRekeySA          = 16393

	rekeyNonceLength = 32
)

var (
	errChildRekeyInProgress = errors.New("ike: a CHILD_SA rekey is already in progress")
	// errChildRekeyTemporary is the peer asking to retry later (RFC 7296
	// Section 2.25), typically because it is rekeying the same SA itself.
	errChildRekeyTemporary = errors.New("ike: peer answered the CHILD_SA rekey with TEMPORARY_FAILURE")
	// errChildRekeyInstall means the data plane could not take the new SA
	// pair after the peer agreed to it; the tunnel state is then unknown.
	errChildRekeyInstall = errors.New("ike: install rekeyed CHILD_SA")
)

// childSAManager keeps the CHILD_SA of one IKE SA alive by rekeying it with
// CREATE_CHILD_SA (RFC 7296 Section 1.3.3) instead of tearing the tunnel down,
// and answers the rekeys the ePDG starts. The inner address, the TUN, and
// everything riding on them, IMS included, are untouched by a rekey.
type childSAManager struct {
	relay  *sessionRelay
	handle ChildSARekeyer
	// transforms are the ESP transforms negotiated in IKE_AUTH. A rekey
	// offers exactly these again: the ePDG already accepted them, and the
	// data plane only implements what was negotiated.
	transforms []transform
	espSuite   espSuite
	// tsi and tsr are this end's selectors as the IKE_AUTH response narrowed
	// them, restated unchanged in every rekey this end starts.
	tsi, tsr payload
	random   io.Reader
	logger   *slog.Logger
	name     string

	mu sync.Mutex
	// suite and skd are the current IKE SA's, which every CREATE_CHILD_SA
	// derives keys from; an IKE SA rekey replaces both. dhGroup is the IKE
	// SA group, offered for PFS when the ePDG insists.
	suite    negotiatedSuite
	skd      []byte
	dhGroup  uint16
	inbound  uint32
	outbound uint32
	// retiring maps a replaced inbound SPI to the outbound SPI it was paired
	// with, until the DELETE of that pair completes.
	retiring map[uint32]uint32
	rekeying bool
}

type childSARekeyResult struct {
	outboundSPI uint32
	suite       espSuite
	keys        ChildSARekey
	pfs         bool
}

// rekey replaces the current CHILD_SA and deletes the old one.
func (manager *childSAManager) rekey(ctx context.Context) error {
	manager.mu.Lock()
	if manager.rekeying {
		manager.mu.Unlock()
		return errChildRekeyInProgress
	}
	manager.rekeying = true
	oldInbound, oldOutbound := manager.inbound, manager.outbound
	manager.mu.Unlock()
	defer manager.finishRekey()
	return manager.rekeyChild(ctx, oldInbound, oldOutbound)
}

func (manager *childSAManager) rekeyChild(ctx context.Context, oldInbound, oldOutbound uint32) error {
	newInbound, err := manager.newInboundSPI()
	if err != nil {
		return err
	}
	result, err := manager.createChildSA(ctx, oldInbound, newInbound, 0)
	var pfs pfsRequiredError
	if errors.As(err, &pfs) {
		result, err = manager.createChildSA(ctx, oldInbound, newInbound, pfs.group)
	}
	if err != nil {
		return err
	}
	if err := manager.handle.RekeyChildSA(result.keys); err != nil {
		return fmt.Errorf("%w: %w", errChildRekeyInstall, err)
	}
	manager.mu.Lock()
	manager.retiring[oldInbound] = oldOutbound
	manager.inbound = newInbound
	manager.outbound = result.outboundSPI
	manager.mu.Unlock()
	manager.relay.setChildSPIs(newInbound, result.outboundSPI)

	// RFC 7296 Section 2.8: the initiator of the rekey deletes the old pair.
	// The response names the ePDG's half of it; either way the pair is gone.
	_, deleteErr := manager.relay.request(ctx, exchangeInformational, []payload{{
		Type: payloadDelete,
		Body: espDeleteBody([]uint32{oldInbound}),
	}})
	manager.retire(oldInbound)
	if deleteErr != nil {
		return fmt.Errorf("ike: delete replaced CHILD_SA: %w", deleteErr)
	}
	manager.log("VoWiFi CHILD_SA rekeyed",
		"event", "ike_child_sa_rekeyed",
		"initiator", "local",
		"pfs", result.pfs,
		"old_inbound_spi", spiHex(oldInbound),
		"new_inbound_spi", spiHex(newInbound),
		"new_outbound_spi", spiHex(result.outboundSPI),
	)
	return nil
}

func (manager *childSAManager) finishRekey() {
	manager.mu.Lock()
	manager.rekeying = false
	manager.mu.Unlock()
}

// pfsRequiredError reports that the ePDG wants a fresh Diffie-Hellman
// exchange in the rekey, and with which group.
type pfsRequiredError struct {
	group uint16
	cause string
}

func (err pfsRequiredError) Error() string {
	return fmt.Sprintf("ike: CHILD_SA rekey requires PFS with DH group %d (%s)", err.group, err.cause)
}

// ikeParameters returns the current IKE SA's suite, SK_d and DH group.
func (manager *childSAManager) ikeParameters() (negotiatedSuite, []byte, uint16) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.suite, manager.skd, manager.dhGroup
}

// createChildSA runs one CREATE_CHILD_SA rekey exchange. group 0 asks for no
// PFS; a refusal that names a usable group comes back as pfsRequiredError.
func (manager *childSAManager) createChildSA(
	ctx context.Context,
	oldInbound uint32,
	newInbound uint32,
	group uint16,
) (childSARekeyResult, error) {
	ikeSuite, skd, ikeGroup := manager.ikeParameters()
	nonce := make([]byte, rekeyNonceLength)
	if _, err := io.ReadFull(manager.random, nonce); err != nil {
		return childSARekeyResult{}, fmt.Errorf("ike: generate rekey nonce: %w", err)
	}
	transforms := append([]transform(nil), manager.transforms...)
	var dh *dhExchange
	if group != 0 {
		var err error
		dh, err = newDHExchange(group, manager.random)
		if err != nil {
			return childSARekeyResult{}, err
		}
		transforms = append(transforms, transform{Type: transformDH, ID: group})
	}
	var spi [4]byte
	binary.BigEndian.PutUint32(spi[:], newInbound)
	saBody, err := marshalProposals([]proposal{{
		Number:     1,
		Protocol:   protocolESP,
		SPI:        spi[:],
		Transforms: transforms,
	}})
	if err != nil {
		return childSARekeyResult{}, err
	}
	payloads := []payload{
		rekeySANotify(notifyRekeySA, oldInbound),
		{Type: payloadSA, Body: saBody},
		{Type: payloadNonce, Body: nonce},
	}
	if dh != nil {
		payloads = append(payloads, payload{Type: payloadKE, Body: keyExchangeBody(group, dh.Public)})
	}
	payloads = append(payloads, manager.tsi, manager.tsr)

	response, err := manager.relay.request(ctx, exchangeCreateChildSA, payloads)
	if err != nil {
		return childSARekeyResult{}, fmt.Errorf("ike: CHILD_SA rekey exchange: %w", err)
	}
	if err := rekeyRefusal(response, group, ikeGroup); err != nil {
		return childSARekeyResult{}, err
	}
	saPayload, err := onePayload(response, payloadSA)
	if err != nil {
		return childSARekeyResult{}, fmt.Errorf("ike: CHILD_SA rekey response: %w", err)
	}
	selected, err := parseProposals(saPayload.Body)
	if err != nil || len(selected) != 1 {
		return childSARekeyResult{}, errors.New("ike: CHILD_SA rekey response did not select exactly one proposal")
	}
	espTransforms, selectedGroup := splitDHTransform(selected[0].Transforms)
	if selectedGroup != group {
		return childSARekeyResult{}, fmt.Errorf("ike: CHILD_SA rekey selected DH group %d, offered %d", selectedGroup, group)
	}
	suite, err := parseESPSuite(proposal{Protocol: selected[0].Protocol, SPI: selected[0].SPI, Transforms: espTransforms})
	if err != nil {
		return childSARekeyResult{}, err
	}
	if suite != manager.espSuite {
		return childSARekeyResult{}, errors.New("ike: CHILD_SA rekey selected a suite that was not offered")
	}
	outbound := binary.BigEndian.Uint32(selected[0].SPI)
	if outbound == 0 {
		return childSARekeyResult{}, errors.New("ike: CHILD_SA rekey response has a zero SPI")
	}
	responderNonce, err := onePayload(response, payloadNonce)
	if err != nil {
		return childSARekeyResult{}, fmt.Errorf("ike: CHILD_SA rekey response: %w", err)
	}
	if len(responderNonce.Body) < 16 || len(responderNonce.Body) > 256 {
		return childSARekeyResult{}, errors.New("ike: CHILD_SA rekey nonce length is outside 16..256 bytes")
	}
	var shared []byte
	if dh != nil {
		ke, err := onePayload(response, payloadKE)
		if err != nil {
			return childSARekeyResult{}, fmt.Errorf("ike: CHILD_SA rekey response: %w", err)
		}
		if len(ke.Body) < 4 || binary.BigEndian.Uint16(ke.Body[0:2]) != group {
			return childSARekeyResult{}, errors.New("ike: CHILD_SA rekey KE group does not match the offer")
		}
		if shared, err = dh.shared(ke.Body[4:]); err != nil {
			return childSARekeyResult{}, err
		}
	}
	initiatorSelectors, responderSelectors, err := rekeySelectors(response)
	if err != nil {
		return childSARekeyResult{}, err
	}
	// RFC 7296 Section 2.17: KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr), and
	// this end initiated the exchange, so the first keys protect its traffic.
	outEnc, outAuth, inEnc, inAuth, err := deriveChildSAKeys(
		ikeSuite, suite, skd, append(shared, nonce...), responderNonce.Body,
	)
	if err != nil {
		return childSARekeyResult{}, err
	}
	encryption, integrity := espSuiteNames(suite)
	return childSARekeyResult{
		outboundSPI: outbound,
		suite:       suite,
		pfs:         dh != nil,
		keys: ChildSARekey{
			InboundSPI:         newInbound,
			OutboundSPI:        outbound,
			Encryption:         encryption,
			Integrity:          integrity,
			InboundEncKey:      inEnc,
			InboundAuthKey:     inAuth,
			OutboundEncKey:     outEnc,
			OutboundAuthKey:    outAuth,
			InitiatorSelectors: initiatorSelectors,
			ResponderSelectors: responderSelectors,
			OutboundNow:        true,
		},
	}, nil
}

// rekeyRefusal turns an error notification in a CREATE_CHILD_SA response into
// an error, recognising the two ways an ePDG asks for PFS.
func rekeyRefusal(response []payload, offeredGroup uint16, ikeGroup uint16) error {
	for _, item := range payloadsOfType(response, payloadNotify) {
		kind, data, err := parseNotify(item)
		if err != nil || kind >= 16384 {
			continue
		}
		switch kind {
		case notifyInvalidKE:
			if len(data) >= 2 && offeredGroup == 0 {
				if wanted := binary.BigEndian.Uint16(data[0:2]); wanted == dhMODP1024 || wanted == dhMODP2048 {
					return pfsRequiredError{group: wanted, cause: ikeNotifyName(kind)}
				}
			}
		case notifyNoProposal:
			if offeredGroup == 0 {
				return pfsRequiredError{group: ikeGroup, cause: ikeNotifyName(kind)}
			}
		case notifyTemporaryFailure:
			return errChildRekeyTemporary
		}
		return fmt.Errorf("ike: peer refused the CHILD_SA rekey with %s", ikeNotifyName(kind))
	}
	return nil
}

// peerCreateChildSA answers a CREATE_CHILD_SA the ePDG started: a rekey of
// the current CHILD_SA or of the IKE SA. A request for an additional
// CHILD_SA is declined with NO_ADDITIONAL_SAS.
func (manager *childSAManager) peerCreateChildSA(request []payload) ([]payload, func()) {
	rekeyed, isRekey := rekeySPI(request)
	if !isRekey {
		if isIKERekeyRequest(request) {
			return manager.peerRekeyIKE(request)
		}
		manager.log("VoWiFi peer CREATE_CHILD_SA declined",
			"event", "ike_peer_create_child_sa_declined",
			"reason", "not_a_child_sa_rekey",
			"payloads", payloadTypeNames(request),
		)
		return []payload{makeNotify(notifyNoAdditionalSAs, nil)}, nil
	}
	return manager.peerRekeyChild(request, rekeyed), nil
}

func (manager *childSAManager) peerRekeyChild(request []payload, rekeyed uint32) []payload {
	manager.mu.Lock()
	if manager.rekeying {
		manager.mu.Unlock()
		return []payload{rekeySANotify(notifyTemporaryFailure, rekeyed)}
	}
	// The peer names the SA by the SPI it receives on, our outbound SPI.
	if rekeyed != manager.outbound {
		manager.mu.Unlock()
		return []payload{rekeySANotify(notifyChildSANotFound, rekeyed)}
	}
	manager.rekeying = true
	oldInbound, oldOutbound := manager.inbound, manager.outbound
	manager.mu.Unlock()
	defer manager.finishRekey()

	response, result, err := manager.answerRekey(request)
	if err != nil {
		manager.log("VoWiFi peer CHILD_SA rekey refused",
			"event", "ike_peer_child_sa_rekey_refused",
			"error", err.Error(),
		)
		return response
	}
	manager.mu.Lock()
	manager.retiring[oldInbound] = oldOutbound
	manager.inbound = result.keys.InboundSPI
	manager.outbound = result.outboundSPI
	manager.mu.Unlock()
	manager.relay.setChildSPIs(result.keys.InboundSPI, result.outboundSPI)
	manager.log("VoWiFi CHILD_SA rekeyed",
		"event", "ike_child_sa_rekeyed",
		"initiator", "peer",
		"pfs", result.pfs,
		"old_inbound_spi", spiHex(oldInbound),
		"new_inbound_spi", spiHex(result.keys.InboundSPI),
		"new_outbound_spi", spiHex(result.outboundSPI),
	)
	return response
}

// answerRekey builds the response to a peer rekey and installs the new pair.
// Its outbound half waits until the peer shows it holds the response.
func (manager *childSAManager) answerRekey(request []payload) ([]payload, childSARekeyResult, error) {
	noProposal := []payload{makeNotify(notifyNoProposal, nil)}
	saPayload, err := onePayload(request, payloadSA)
	if err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	offers, err := parseProposals(saPayload.Body)
	if err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	initiatorNonce, err := onePayload(request, payloadNonce)
	if err != nil || len(initiatorNonce.Body) < 16 || len(initiatorNonce.Body) > 256 {
		return noProposal, childSARekeyResult{}, errors.New("ike: peer rekey nonce is missing or malformed")
	}
	tsi, tsiErr := onePayload(request, payloadTSi)
	tsr, tsrErr := onePayload(request, payloadTSr)
	if tsiErr != nil || tsrErr != nil {
		return []payload{makeNotify(notifyTSUnacceptable, nil)}, childSARekeyResult{}, errors.New("ike: peer rekey omitted traffic selectors")
	}
	keGroup := uint16(0)
	var keBody []byte
	if ke := payloadsOfType(request, payloadKE); len(ke) == 1 && len(ke[0].Body) >= 4 {
		keGroup = binary.BigEndian.Uint16(ke[0].Body[0:2])
		keBody = ke[0].Body[4:]
	}
	ikeSuite, skd, ikeGroup := manager.ikeParameters()
	chosen, peerSPI, ok := manager.chooseProposal(offers, keGroup)
	if !ok {
		if keGroup != 0 && keGroup != dhMODP1024 && keGroup != dhMODP2048 {
			var data [2]byte
			binary.BigEndian.PutUint16(data[:], ikeGroup)
			return []payload{makeNotify(notifyInvalidKE, data[:])}, childSARekeyResult{}, fmt.Errorf("ike: peer rekey used unsupported DH group %d", keGroup)
		}
		return noProposal, childSARekeyResult{}, errors.New("ike: no offered rekey proposal matches the negotiated ESP suite")
	}
	newInbound, err := manager.newInboundSPI()
	if err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	nonce := make([]byte, rekeyNonceLength)
	if _, err := io.ReadFull(manager.random, nonce); err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	var shared, publicValue []byte
	if keGroup != 0 {
		dh, err := newDHExchange(keGroup, manager.random)
		if err != nil {
			return noProposal, childSARekeyResult{}, err
		}
		if shared, err = dh.shared(keBody); err != nil {
			return noProposal, childSARekeyResult{}, err
		}
		publicValue = dh.Public
	}
	// The peer initiated this exchange, so the first keys protect its traffic
	// to us: they are this end's inbound keys.
	inEnc, inAuth, outEnc, outAuth, err := deriveChildSAKeys(
		ikeSuite, manager.espSuite, skd, append(shared, initiatorNonce.Body...), nonce,
	)
	if err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	encryption, integrity := espSuiteNames(manager.espSuite)
	keys := ChildSARekey{
		InboundSPI:      newInbound,
		OutboundSPI:     peerSPI,
		Encryption:      encryption,
		Integrity:       integrity,
		InboundEncKey:   inEnc,
		InboundAuthKey:  inAuth,
		OutboundEncKey:  outEnc,
		OutboundAuthKey: outAuth,
	}
	if err := manager.handle.RekeyChildSA(keys); err != nil {
		return []payload{rekeySANotify(notifyTemporaryFailure, 0)}, childSARekeyResult{}, err
	}
	var spi [4]byte
	binary.BigEndian.PutUint32(spi[:], newInbound)
	saBody, err := marshalProposals([]proposal{{
		Number:     chosen.Number,
		Protocol:   protocolESP,
		SPI:        spi[:],
		Transforms: chosen.Transforms,
	}})
	if err != nil {
		return noProposal, childSARekeyResult{}, err
	}
	response := []payload{
		{Type: payloadSA, Body: saBody},
		{Type: payloadNonce, Body: nonce},
	}
	if keGroup != 0 {
		response = append(response, payload{Type: payloadKE, Body: keyExchangeBody(keGroup, publicValue)})
	}
	response = append(response, tsi, tsr)
	return response, childSARekeyResult{outboundSPI: peerSPI, keys: keys, pfs: keGroup != 0}, nil
}

// chooseProposal picks the offered ESP proposal carrying exactly the suite
// already negotiated, with the DH group of the peer's KE payload if it sent
// one. It returns that proposal reduced to the chosen transforms.
func (manager *childSAManager) chooseProposal(offers []proposal, keGroup uint16) (proposal, uint32, bool) {
	for _, offer := range offers {
		if offer.Protocol != protocolESP || len(offer.SPI) != 4 {
			continue
		}
		peerSPI := binary.BigEndian.Uint32(offer.SPI)
		if peerSPI == 0 {
			continue
		}
		var encryption, integrity *transform
		esnOffered, noESN, dhOffered, dhMatch := false, false, false, keGroup == 0
		for index := range offer.Transforms {
			candidate := offer.Transforms[index]
			switch candidate.Type {
			case transformEncryption:
				if candidate.ID == manager.espSuite.EncryptionID && candidate.KeyLength == manager.espSuite.EncryptionBits {
					encryption = &offer.Transforms[index]
				}
			case transformIntegrity:
				if candidate.ID == manager.espSuite.IntegrityID {
					integrity = &offer.Transforms[index]
				}
			case transformESN:
				esnOffered = true
				if candidate.ID == 0 {
					noESN = true
				}
			case transformDH:
				if candidate.ID != 0 {
					dhOffered = true
				}
				if keGroup != 0 && candidate.ID == keGroup {
					dhMatch = true
				}
			}
		}
		if encryption == nil || integrity == nil || (esnOffered && !noESN) || !dhMatch {
			continue
		}
		if keGroup == 0 && dhOffered && !proposalAllowsNoDH(offer) {
			continue
		}
		chosen := proposal{Number: offer.Number, Protocol: protocolESP, Transforms: []transform{*encryption, *integrity}}
		if keGroup != 0 {
			chosen.Transforms = append(chosen.Transforms, transform{Type: transformDH, ID: keGroup})
		}
		chosen.Transforms = append(chosen.Transforms, transform{Type: transformESN, ID: 0})
		return chosen, peerSPI, true
	}
	return proposal{}, 0, false
}

func proposalAllowsNoDH(offer proposal) bool {
	for _, candidate := range offer.Transforms {
		if candidate.Type == transformDH && candidate.ID == 0 {
			return true
		}
	}
	return false
}

// peerDeleteChildSA handles the ePDG deleting CHILD_SAs by its inbound SPIs.
// A pair replaced by a rekey is retired quietly; the current pair is reported
// so the relay can treat it as the tunnel ending.
func (manager *childSAManager) peerDeleteChildSA(spis []uint32) ([]uint32, bool) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	var paired []uint32
	current := false
	for _, spi := range spis {
		if spi == manager.outbound {
			current = true
			continue
		}
		for inbound, outbound := range manager.retiring {
			if outbound == spi {
				paired = append(paired, inbound)
				delete(manager.retiring, inbound)
				manager.handle.RetireChildSA(inbound)
				break
			}
		}
	}
	if len(paired) > 0 {
		// Deleting the old pair also proves the peer holds the new one.
		manager.handle.ActivateChildSAOutbound(manager.inbound)
	}
	return paired, current
}

func (manager *childSAManager) retire(inbound uint32) {
	manager.mu.Lock()
	delete(manager.retiring, inbound)
	manager.mu.Unlock()
	manager.handle.RetireChildSA(inbound)
}

func (manager *childSAManager) newInboundSPI() (uint32, error) {
	for {
		var encoded [4]byte
		if err := fillNonzero(manager.random, encoded[:]); err != nil {
			return 0, err
		}
		spi := binary.BigEndian.Uint32(encoded[:])
		manager.mu.Lock()
		_, retiring := manager.retiring[spi]
		inUse := spi == manager.inbound || retiring
		manager.mu.Unlock()
		if !inUse {
			return spi, nil
		}
	}
}

func (manager *childSAManager) log(message string, attributes ...any) {
	if manager.logger == nil {
		return
	}
	manager.logger.Info(message, append([]any{"category", "vowifi", "tunnel", manager.name}, attributes...)...)
}

// rekeySANotify builds a notification about an ESP SA, such as REKEY_SA,
// which carries the SPI of the SA it concerns (RFC 7296 Section 3.10).
func rekeySANotify(kind uint16, spi uint32) payload {
	if spi == 0 {
		return makeNotify(kind, nil)
	}
	body := make([]byte, 8)
	body[0] = protocolESP
	body[1] = 4
	binary.BigEndian.PutUint16(body[2:4], kind)
	binary.BigEndian.PutUint32(body[4:8], spi)
	return payload{Type: payloadNotify, Body: body}
}

// rekeySPI returns the SPI of the ESP SA a CREATE_CHILD_SA request rekeys.
func rekeySPI(request []payload) (uint32, bool) {
	for _, item := range payloadsOfType(request, payloadNotify) {
		if len(item.Body) == 8 &&
			binary.BigEndian.Uint16(item.Body[2:4]) == notifyRekeySA &&
			item.Body[0] == protocolESP && item.Body[1] == 4 {
			return binary.BigEndian.Uint32(item.Body[4:8]), true
		}
	}
	return 0, false
}

func rekeySelectors(response []payload) ([]trafficSelector, []trafficSelector, error) {
	tsi, err := onePayload(response, payloadTSi)
	if err != nil {
		return nil, nil, fmt.Errorf("ike: CHILD_SA rekey response: %w", err)
	}
	tsr, err := onePayload(response, payloadTSr)
	if err != nil {
		return nil, nil, fmt.Errorf("ike: CHILD_SA rekey response: %w", err)
	}
	initiator, err := parseTrafficSelectors(tsi)
	if err != nil {
		return nil, nil, err
	}
	responder, err := parseTrafficSelectors(tsr)
	if err != nil {
		return nil, nil, err
	}
	return initiator, responder, nil
}

func splitDHTransform(transforms []transform) ([]transform, uint16) {
	var rest []transform
	group := uint16(0)
	for _, candidate := range transforms {
		if candidate.Type == transformDH {
			group = candidate.ID
			continue
		}
		rest = append(rest, candidate)
	}
	return rest, group
}

func keyExchangeBody(group uint16, public []byte) []byte {
	body := make([]byte, 4+len(public))
	binary.BigEndian.PutUint16(body[0:2], group)
	copy(body[4:], public)
	return body
}

func payloadTypeNames(payloads []payload) []string {
	names := make([]string, 0, len(payloads))
	for _, item := range payloads {
		name := fmt.Sprintf("%d", item.Type)
		if item.Type == payloadNotify {
			if kind, _, err := parseNotify(item); err == nil {
				name = fmt.Sprintf("N(%d)", kind)
				if kind == notifyRekeySA {
					name = "N(REKEY_SA)"
				} else if kind < 16384 {
					name = "N(" + ikeNotifyName(kind) + ")"
				}
			}
		} else if item.Type == payloadSA {
			if proposals, err := parseProposals(item.Body); err == nil && len(proposals) > 0 {
				name = fmt.Sprintf("SA(protocol=%d)", proposals[0].Protocol)
			}
		}
		names = append(names, name)
	}
	return names
}

func spiHex(spi uint32) string {
	return fmt.Sprintf("%08x", spi)
}
