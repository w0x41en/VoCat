package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type recordingRekeyer struct {
	mu        sync.Mutex
	rekeys    []ChildSARekey
	retired   []uint32
	activated []uint32
}

func (rekeyer *recordingRekeyer) RekeyChildSA(rekey ChildSARekey) error {
	rekeyer.mu.Lock()
	defer rekeyer.mu.Unlock()
	rekeyer.rekeys = append(rekeyer.rekeys, rekey)
	return nil
}

func (rekeyer *recordingRekeyer) ActivateChildSAOutbound(inbound uint32) {
	rekeyer.mu.Lock()
	defer rekeyer.mu.Unlock()
	rekeyer.activated = append(rekeyer.activated, inbound)
}

func (rekeyer *recordingRekeyer) RetireChildSA(inbound uint32) {
	rekeyer.mu.Lock()
	defer rekeyer.mu.Unlock()
	rekeyer.retired = append(rekeyer.retired, inbound)
}

func (*recordingRekeyer) Close(context.Context) error { return nil }

func (rekeyer *recordingRekeyer) snapshot() ([]ChildSARekey, []uint32, []uint32) {
	rekeyer.mu.Lock()
	defer rekeyer.mu.Unlock()
	return append([]ChildSARekey(nil), rekeyer.rekeys...),
		append([]uint32(nil), rekeyer.retired...),
		append([]uint32(nil), rekeyer.activated...)
}

const (
	testChildInbound  = uint32(0x11223344)
	testChildOutbound = uint32(0x55667788)
)

func testESPTransforms() []transform {
	return []transform{
		{Type: transformEncryption, ID: encryptionAESCBC, KeyLength: 128},
		{Type: transformIntegrity, ID: integrityHMACSHA1_96},
		{Type: transformESN, ID: 0},
	}
}

type rekeyFixture struct {
	transport *fakeSessionTransport
	relay     *sessionRelay
	manager   *childSAManager
	rekeyer   *recordingRekeyer
	suite     negotiatedSuite
	keys      ikeKeys
	spii      [8]byte
	spir      [8]byte
}

func newRekeyFixture(t *testing.T) *rekeyFixture {
	t.Helper()
	transport := newFakeSessionTransport()
	suite, keys, spii, spir := relayTestCrypto()
	keys.SKd = bytes.Repeat([]byte{0x15}, 20)
	relay := newSessionRelay(transport, suite, keys, spii, spir, 9, true, time.Hour)
	relay.setChildSPIs(testChildInbound, testChildOutbound)
	t.Cleanup(func() { _ = relay.Close() })
	espSuite, err := parseESPSuite(proposal{Protocol: protocolESP, SPI: []byte{1, 2, 3, 4}, Transforms: testESPTransforms()})
	if err != nil {
		t.Fatal(err)
	}
	rekeyer := &recordingRekeyer{}
	manager := &childSAManager{
		relay:      relay,
		handle:     rekeyer,
		suite:      suite,
		skd:        keys.SKd,
		transforms: testESPTransforms(),
		espSuite:   espSuite,
		tsi:        dualStackTrafficSelectors(payloadTSi),
		tsr:        dualStackTrafficSelectors(payloadTSr),
		dhGroup:    dhMODP1024,
		random:     bytes.NewReader(bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 4096)),
		name:       "vocat-test",
		inbound:    testChildInbound,
		outbound:   testChildOutbound,
		retiring:   make(map[uint32]uint32),
	}
	relay.setChildHandler(manager)
	return &rekeyFixture{
		transport: transport, relay: relay, manager: manager, rekeyer: rekeyer,
		suite: suite, keys: keys, spii: spii, spir: spir,
	}
}

// readRequest plays the ePDG receiving a request this end initiated.
func (fixture *rekeyFixture) readRequest(t *testing.T) (ikeHeader, []payload) {
	t.Helper()
	select {
	case sent := <-fixture.transport.sent:
		if !sent.ike {
			t.Fatal("IKE request was sent as ESP")
		}
		header, payloads, err := decryptPayloads(sent.data, fixture.suite, fixture.keys.SKei, fixture.keys.SKai)
		if err != nil {
			t.Fatalf("decrypt request: %v", err)
		}
		if header.Flags != flagInitiator {
			t.Fatalf("request flags = %#x, want initiator request", header.Flags)
		}
		return header, payloads
	case <-time.After(2 * time.Second):
		t.Fatal("no IKE request was sent")
		return ikeHeader{}, nil
	}
}

// respond plays the ePDG answering a request this end initiated.
func (fixture *rekeyFixture) respond(t *testing.T, request ikeHeader, payloads []payload) {
	t.Helper()
	packet, err := encryptPayloads(ikeHeader{
		InitiatorSPI: fixture.spii,
		ResponderSPI: fixture.spir,
		Exchange:     request.Exchange,
		Flags:        flagResponse,
		MessageID:    request.MessageID,
	}, payloads, fixture.suite, fixture.keys.SKer, fixture.keys.SKar, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: packet}
}

func espSA(t *testing.T, number uint8, spi uint32, transforms []transform) payload {
	t.Helper()
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], spi)
	body, err := marshalProposals([]proposal{{Number: number, Protocol: protocolESP, SPI: encoded[:], Transforms: transforms}})
	if err != nil {
		t.Fatal(err)
	}
	return payload{Type: payloadSA, Body: body}
}

func expectedChildKeys(t *testing.T, fixture *rekeyFixture, seed []byte) [][]byte {
	t.Helper()
	stream, err := prfPlus(fixture.suite, fixture.keys.SKd, seed, 2*(16+20))
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{stream[0:16], stream[16:36], stream[36:52], stream[52:72]}
}

func TestChildSARekeyInitiatorReplacesAndDeletesOldPair(t *testing.T) {
	fixture := newRekeyFixture(t)
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekey(context.Background()) }()

	header, request := fixture.readRequest(t)
	if header.Exchange != exchangeCreateChildSA || header.MessageID != 9 {
		t.Fatalf("rekey request header = %#v, want CREATE_CHILD_SA message 9", header)
	}
	if spi, ok := rekeySPI(request); !ok || spi != testChildInbound {
		t.Fatalf("REKEY_SA = (%08x, %t), want our inbound SPI %08x", spi, ok, testChildInbound)
	}
	saPayload, err := onePayload(request, payloadSA)
	if err != nil {
		t.Fatal(err)
	}
	offers, err := parseProposals(saPayload.Body)
	if err != nil || len(offers) != 1 {
		t.Fatalf("rekey SA = %#v, %v", offers, err)
	}
	if offers[0].Protocol != protocolESP || len(offers[0].Transforms) != 3 {
		t.Fatalf("rekey proposal = %#v, want the negotiated ESP transforms only", offers[0])
	}
	newInbound := binary.BigEndian.Uint32(offers[0].SPI)
	if newInbound == 0 || newInbound == testChildInbound {
		t.Fatalf("rekey inbound SPI = %08x", newInbound)
	}
	if len(payloadsOfType(request, payloadKE)) != 0 {
		t.Fatal("first rekey attempt offered PFS")
	}
	nonce, err := onePayload(request, payloadNonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []uint8{payloadTSi, payloadTSr} {
		if _, err := onePayload(request, kind); err != nil {
			t.Fatalf("rekey request traffic selector %d: %v", kind, err)
		}
	}

	const peerInbound = uint32(0x99aabbcc)
	responderNonce := bytes.Repeat([]byte{0x77}, 32)
	fixture.respond(t, header, []payload{
		espSA(t, 1, peerInbound, testESPTransforms()),
		{Type: payloadNonce, Body: responderNonce},
		dualStackTrafficSelectors(payloadTSi),
		dualStackTrafficSelectors(payloadTSr),
	})

	deleteHeader, deletePayloads := fixture.readRequest(t)
	if deleteHeader.Exchange != exchangeInformational || deleteHeader.MessageID != 10 {
		t.Fatalf("delete request header = %#v, want INFORMATIONAL message 10", deleteHeader)
	}
	deleted, err := onePayload(deletePayloads, payloadDelete)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(deleted.Body, espDeleteBody([]uint32{testChildInbound})) {
		t.Fatalf("delete body = %x, want old inbound SPI", deleted.Body)
	}
	fixture.respond(t, deleteHeader, []payload{{Type: payloadDelete, Body: espDeleteBody([]uint32{testChildOutbound})}})

	if err := <-done; err != nil {
		t.Fatalf("rekey() error = %v", err)
	}
	rekeys, retired, _ := fixture.rekeyer.snapshot()
	if len(rekeys) != 1 {
		t.Fatalf("installed rekeys = %d, want 1", len(rekeys))
	}
	installed := rekeys[0]
	if installed.InboundSPI != newInbound || installed.OutboundSPI != peerInbound || !installed.OutboundNow {
		t.Fatalf("installed SA pair = %#v", installed)
	}
	// This end initiated the exchange, so its outbound keys come first.
	want := expectedChildKeys(t, fixture, append(append([]byte(nil), nonce.Body...), responderNonce...))
	if !bytes.Equal(installed.OutboundEncKey, want[0]) || !bytes.Equal(installed.OutboundAuthKey, want[1]) ||
		!bytes.Equal(installed.InboundEncKey, want[2]) || !bytes.Equal(installed.InboundAuthKey, want[3]) {
		t.Fatal("rekeyed CHILD_SA keys are not KEYMAT = prf+(SK_d, Ni | Nr) in initiator order")
	}
	if len(retired) != 1 || retired[0] != testChildInbound {
		t.Fatalf("retired = %x, want old inbound SPI", retired)
	}
	if fixture.manager.inbound != newInbound || fixture.manager.outbound != peerInbound || len(fixture.manager.retiring) != 0 {
		t.Fatalf("manager state = in %08x out %08x retiring %v", fixture.manager.inbound, fixture.manager.outbound, fixture.manager.retiring)
	}
	// The closing IKE SA DELETE continues the same message-ID sequence.
	if err := fixture.relay.sendIKEDelete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if closing, _ := fixture.readRequest(t); closing.MessageID != 11 {
		t.Fatalf("IKE SA DELETE message ID = %d, want 11", closing.MessageID)
	}
}

func TestChildSARekeyRetriesWithPFSWhenPeerRequiresIt(t *testing.T) {
	fixture := newRekeyFixture(t)
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekey(context.Background()) }()

	first, _ := fixture.readRequest(t)
	fixture.respond(t, first, []payload{makeNotify(notifyNoProposal, nil)})

	second, request := fixture.readRequest(t)
	if second.Exchange != exchangeCreateChildSA || second.MessageID != first.MessageID+1 {
		t.Fatalf("PFS retry header = %#v", second)
	}
	ke, err := onePayload(request, payloadKE)
	if err != nil {
		t.Fatalf("PFS retry KE: %v", err)
	}
	if binary.BigEndian.Uint16(ke.Body[0:2]) != dhMODP1024 {
		t.Fatalf("PFS retry KE group = %d", binary.BigEndian.Uint16(ke.Body[0:2]))
	}
	saPayload, _ := onePayload(request, payloadSA)
	offers, _ := parseProposals(saPayload.Body)
	if _, group := splitDHTransform(offers[0].Transforms); group != dhMODP1024 {
		t.Fatalf("PFS retry proposal DH group = %d", group)
	}
	nonce, _ := onePayload(request, payloadNonce)

	peer, err := newDHExchange(dhMODP1024, bytes.NewReader(bytes.Repeat([]byte{0x42}, 256)))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := peer.shared(ke.Body[4:])
	if err != nil {
		t.Fatal(err)
	}
	responderNonce := bytes.Repeat([]byte{0x78}, 32)
	transforms := append(testESPTransforms(), transform{Type: transformDH, ID: dhMODP1024})
	fixture.respond(t, second, []payload{
		espSA(t, 1, 0x0badf00d, transforms),
		{Type: payloadNonce, Body: responderNonce},
		{Type: payloadKE, Body: keyExchangeBody(dhMODP1024, peer.Public)},
		dualStackTrafficSelectors(payloadTSi),
		dualStackTrafficSelectors(payloadTSr),
	})
	deleteHeader, _ := fixture.readRequest(t)
	fixture.respond(t, deleteHeader, nil)
	if err := <-done; err != nil {
		t.Fatalf("rekey() error = %v", err)
	}
	rekeys, _, _ := fixture.rekeyer.snapshot()
	seed := append(append(append([]byte(nil), shared...), nonce.Body...), responderNonce...)
	want := expectedChildKeys(t, fixture, seed)
	if len(rekeys) != 1 || !bytes.Equal(rekeys[0].OutboundEncKey, want[0]) || !bytes.Equal(rekeys[0].InboundAuthKey, want[3]) {
		t.Fatal("PFS rekey keys are not KEYMAT = prf+(SK_d, g^ir | Ni | Nr)")
	}
}

func TestChildSARekeyReportsPeerTemporaryFailureAsRetryable(t *testing.T) {
	fixture := newRekeyFixture(t)
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekey(context.Background()) }()
	header, _ := fixture.readRequest(t)
	fixture.respond(t, header, []payload{makeNotify(notifyTemporaryFailure, nil)})
	if err := <-done; !errors.Is(err, errChildRekeyTemporary) {
		t.Fatalf("rekey() error = %v, want errChildRekeyTemporary", err)
	}
	if rekeys, _, _ := fixture.rekeyer.snapshot(); len(rekeys) != 0 {
		t.Fatal("a refused rekey installed an SA")
	}
	if fixture.manager.inbound != testChildInbound || fixture.manager.rekeying {
		t.Fatal("a refused rekey changed the current SA")
	}
}

func TestChildSARekeyFailsWhenPeerNeverAnswers(t *testing.T) {
	fixture := newRekeyFixture(t)
	fixture.relay.requestTimeouts = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekey(context.Background()) }()
	first, _ := fixture.readRequest(t)
	retransmitted, _ := fixture.readRequest(t)
	if retransmitted.MessageID != first.MessageID {
		t.Fatalf("retransmission message ID = %d, want %d", retransmitted.MessageID, first.MessageID)
	}
	if err := <-done; !errors.Is(err, errIKERequestTimeout) {
		t.Fatalf("rekey() error = %v, want errIKERequestTimeout", err)
	}
}

func peerRekeyRequest(t *testing.T, fixture *rekeyFixture, messageID uint32, rekeyed uint32, peerSPI uint32, nonce []byte, extra ...payload) {
	t.Helper()
	payloads := []payload{
		rekeySANotify(notifyRekeySA, rekeyed),
		espSA(t, 3, peerSPI, testESPTransforms()),
		{Type: payloadNonce, Body: nonce},
	}
	payloads = append(payloads, extra...)
	payloads = append(payloads, dualStackTrafficSelectors(payloadTSi), dualStackTrafficSelectors(payloadTSr))
	fixture.transport.incoming <- fakeSessionPacket{
		ike:  true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeCreateChildSA, messageID, payloads),
	}
}

func TestChildSARekeyResponderAcceptsPeerRekeyAndRetiresOldPair(t *testing.T) {
	fixture := newRekeyFixture(t)
	const peerNew = uint32(0xcafe0001)
	peerNonce := bytes.Repeat([]byte{0x66}, 32)
	peerRekeyRequest(t, fixture, 20, testChildOutbound, peerNew, peerNonce)

	header, response := relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	if header.Exchange != exchangeCreateChildSA || header.MessageID != 20 {
		t.Fatalf("rekey response header = %#v", header)
	}
	saPayload, err := onePayload(response, payloadSA)
	if err != nil {
		t.Fatalf("rekey response has no SA: %#v", payloadTypeNames(response))
	}
	chosen, err := parseProposals(saPayload.Body)
	if err != nil || len(chosen) != 1 || chosen[0].Number != 3 {
		t.Fatalf("rekey response proposal = %#v, %v", chosen, err)
	}
	newInbound := binary.BigEndian.Uint32(chosen[0].SPI)
	ourNonce, err := onePayload(response, payloadNonce)
	if err != nil {
		t.Fatal(err)
	}
	rekeys, _, _ := fixture.rekeyer.snapshot()
	if len(rekeys) != 1 {
		t.Fatalf("installed rekeys = %d, want 1", len(rekeys))
	}
	installed := rekeys[0]
	if installed.InboundSPI != newInbound || installed.OutboundSPI != peerNew || installed.OutboundNow {
		t.Fatalf("installed SA pair = %#v, want outbound held until the peer uses the new SA", installed)
	}
	// The peer initiated this exchange, so its traffic to us is keyed first.
	want := expectedChildKeys(t, fixture, append(append([]byte(nil), peerNonce...), ourNonce.Body...))
	if !bytes.Equal(installed.InboundEncKey, want[0]) || !bytes.Equal(installed.InboundAuthKey, want[1]) ||
		!bytes.Equal(installed.OutboundEncKey, want[2]) || !bytes.Equal(installed.OutboundAuthKey, want[3]) {
		t.Fatal("peer rekey keys are not in the peer-initiator order")
	}

	// The peer then deletes the pair it replaced, by its own inbound SPI.
	fixture.transport.incoming <- fakeSessionPacket{
		ike: true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeInformational, 21,
			[]payload{{Type: payloadDelete, Body: espDeleteBody([]uint32{testChildOutbound})}}),
	}
	_, deleteResponse := relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	deleted, err := onePayload(deleteResponse, payloadDelete)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(deleted.Body, espDeleteBody([]uint32{testChildInbound})) {
		t.Fatalf("delete response = %x, want our old inbound SPI", deleted.Body)
	}
	select {
	case <-fixture.relay.done:
		t.Fatalf("deleting the replaced pair tore the tunnel down: %v", fixture.relay.terminalError())
	case <-time.After(30 * time.Millisecond):
	}
	_, retired, activated := fixture.rekeyer.snapshot()
	if len(retired) != 1 || retired[0] != testChildInbound || len(activated) != 1 || activated[0] != newInbound {
		t.Fatalf("retired = %x activated = %x", retired, activated)
	}

	// Deleting the pair that now carries traffic still ends the tunnel.
	fixture.transport.incoming <- fakeSessionPacket{
		ike: true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeInformational, 22,
			[]payload{{Type: payloadDelete, Body: espDeleteBody([]uint32{peerNew})}}),
	}
	_, finalResponse := relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	final, err := onePayload(finalResponse, payloadDelete)
	if err != nil || binary.BigEndian.Uint32(final.Body[4:8]) != newInbound {
		t.Fatalf("current-SA delete response = %x, %v; want our new inbound SPI", final.Body, err)
	}
	select {
	case <-fixture.relay.done:
	case <-time.After(time.Second):
		t.Fatal("deleting the current CHILD_SA did not end the tunnel")
	}
	if !errors.Is(fixture.relay.terminalError(), ErrPeerDeletedChildSA) {
		t.Fatalf("terminal error = %v", fixture.relay.terminalError())
	}
}

func TestChildSARekeyResponderAnswersPFSRekey(t *testing.T) {
	fixture := newRekeyFixture(t)
	peer, err := newDHExchange(dhMODP1024, bytes.NewReader(bytes.Repeat([]byte{0x24}, 256)))
	if err != nil {
		t.Fatal(err)
	}
	peerNonce := bytes.Repeat([]byte{0x67}, 32)
	payloads := []payload{
		rekeySANotify(notifyRekeySA, testChildOutbound),
		espSA(t, 1, 0xcafe0002, append(testESPTransforms(), transform{Type: transformDH, ID: dhMODP1024})),
		{Type: payloadNonce, Body: peerNonce},
		{Type: payloadKE, Body: keyExchangeBody(dhMODP1024, peer.Public)},
		dualStackTrafficSelectors(payloadTSi),
		dualStackTrafficSelectors(payloadTSr),
	}
	fixture.transport.incoming <- fakeSessionPacket{
		ike:  true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeCreateChildSA, 30, payloads),
	}
	_, response := relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	ke, err := onePayload(response, payloadKE)
	if err != nil {
		t.Fatalf("PFS rekey response has no KE: %v", payloadTypeNames(response))
	}
	shared, err := peer.shared(ke.Body[4:])
	if err != nil {
		t.Fatal(err)
	}
	ourNonce, _ := onePayload(response, payloadNonce)
	rekeys, _, _ := fixture.rekeyer.snapshot()
	seed := append(append(append([]byte(nil), shared...), peerNonce...), ourNonce.Body...)
	want := expectedChildKeys(t, fixture, seed)
	if len(rekeys) != 1 || !bytes.Equal(rekeys[0].InboundEncKey, want[0]) || !bytes.Equal(rekeys[0].OutboundAuthKey, want[3]) {
		t.Fatal("PFS peer rekey keys are not KEYMAT = prf+(SK_d, g^ir | Ni | Nr)")
	}
}

func TestChildSARekeyResponderRejectsUnknownAndUnsupportedRequests(t *testing.T) {
	fixture := newRekeyFixture(t)
	peerRekeyRequest(t, fixture, 40, 0xdeadbeef, 0xcafe0003, bytes.Repeat([]byte{0x68}, 32))
	_, response := relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	if kind, _, err := parseNotify(response[0]); err != nil || kind != notifyChildSANotFound {
		t.Fatalf("unknown-SA rekey response = %v", payloadTypeNames(response))
	}

	// A CREATE_CHILD_SA without REKEY_SA asks for an additional CHILD_SA.
	fixture.transport.incoming <- fakeSessionPacket{
		ike:  true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeCreateChildSA, 41, nil),
	}
	_, response = relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	if kind, _, err := parseNotify(response[0]); err != nil || kind != notifyNoAdditionalSAs {
		t.Fatalf("additional CHILD_SA response = %v", payloadTypeNames(response))
	}

	// A suite other than the negotiated one is not accepted.
	fixture.transport.incoming <- fakeSessionPacket{
		ike: true,
		data: relayEncryptedRequest(t, fixture.suite, fixture.keys, fixture.spii, fixture.spir, exchangeCreateChildSA, 42, []payload{
			rekeySANotify(notifyRekeySA, testChildOutbound),
			espSA(t, 1, 0xcafe0004, []transform{
				{Type: transformEncryption, ID: encryptionAESCBC, KeyLength: 256},
				{Type: transformIntegrity, ID: integrityHMACSHA256_128},
				{Type: transformESN, ID: 0},
			}),
			{Type: payloadNonce, Body: bytes.Repeat([]byte{0x69}, 32)},
			dualStackTrafficSelectors(payloadTSi),
			dualStackTrafficSelectors(payloadTSr),
		}),
	}
	_, response = relaySentResponse(t, fixture.transport, fixture.suite, fixture.keys)
	if kind, _, err := parseNotify(response[0]); err != nil || kind != notifyNoProposal {
		t.Fatalf("other-suite rekey response = %v", payloadTypeNames(response))
	}
	if rekeys, _, _ := fixture.rekeyer.snapshot(); len(rekeys) != 0 {
		t.Fatal("a refused peer rekey installed an SA")
	}
	select {
	case <-fixture.relay.done:
		t.Fatal("a refused peer rekey tore the tunnel down")
	default:
	}
}

func TestSessionLifetimeRekeysInsteadOfReconnecting(t *testing.T) {
	fixture := newRekeyFixture(t)
	session := &Session{children: fixture.manager, child: fixture.rekeyer}
	session.startRekeyMonitor(30*time.Millisecond, 0)
	defer func() {
		session.stopRekeyMonitor()
	}()
	for rekey := 1; rekey <= 3; rekey++ {
		header, request := fixture.readRequest(t)
		if header.Exchange != exchangeCreateChildSA {
			t.Fatalf("lifetime #%d sent exchange %d, want CREATE_CHILD_SA", rekey, header.Exchange)
		}
		if spi, _ := rekeySPI(request); spi != fixture.manager.inbound {
			t.Fatalf("lifetime #%d rekeyed %08x, want the current inbound SA %08x", rekey, spi, fixture.manager.inbound)
		}
		fixture.respond(t, header, []payload{
			espSA(t, 1, 0xd0000000+uint32(rekey), testESPTransforms()),
			{Type: payloadNonce, Body: bytes.Repeat([]byte{byte(rekey)}, 32)},
			dualStackTrafficSelectors(payloadTSi),
			dualStackTrafficSelectors(payloadTSr),
		})
		deleteHeader, _ := fixture.readRequest(t)
		fixture.respond(t, deleteHeader, nil)
	}
	select {
	case err := <-session.failures:
		t.Fatalf("lifetime published a failure: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	if rekeys, retired, _ := fixture.rekeyer.snapshot(); len(rekeys) < 3 || len(retired) < 3 {
		t.Fatalf("rekeys = %d retired = %d, want 3 each", len(rekeys), len(retired))
	}
}

func TestSessionLifetimeKeepsTunnelWhenPeerRefusesRekey(t *testing.T) {
	fixture := newRekeyFixture(t)
	session := &Session{children: fixture.manager, child: fixture.rekeyer}
	session.startRekeyMonitor(10*time.Millisecond, 0)
	defer session.stopRekeyMonitor()
	header, _ := fixture.readRequest(t)
	fixture.respond(t, header, []payload{makeNotify(notifyTSUnacceptable, nil)})
	select {
	case err := <-session.failures:
		t.Fatalf("a refused rekey tore the tunnel down: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestRekeyFatalOnlyForSilenceOrInstallFailure(t *testing.T) {
	if !rekeyFatal(fmt.Errorf("x: %w", errIKERequestTimeout)) || !rekeyFatal(fmt.Errorf("%w: boom", errChildRekeyInstall)) {
		t.Fatal("silence or install failure is not fatal")
	}
	if rekeyFatal(errors.New("ike: peer refused the CHILD_SA rekey with TS_UNACCEPTABLE")) {
		t.Fatal("a refusal is fatal")
	}
}

func TestESPTunnelRekeyOverlapsOldAndNewSAs(t *testing.T) {
	selectors := []trafficSelector{{IPProtocol: 0, StartPort: 0, EndPort: 65535, StartIP: make([]byte, 4), EndIP: []byte{255, 255, 255, 255}}}
	key := func(fill byte, length int) []byte { return bytes.Repeat([]byte{fill}, length) }
	config := func(in, out uint32, fill byte) ChildSAConfig {
		return ChildSAConfig{
			InboundSPI: in, OutboundSPI: out, Encryption: "aes-cbc-128", Integrity: "hmac-sha1-96",
			InboundEncKey: key(fill, 16), InboundAuthKey: key(fill+1, 20),
			OutboundEncKey: key(fill+2, 16), OutboundAuthKey: key(fill+3, 20),
			InitiatorSelectors: selectors, ResponderSelectors: selectors,
		}
	}
	mirror := func(config ChildSAConfig) ChildSAConfig {
		config.InboundSPI, config.OutboundSPI = config.OutboundSPI, config.InboundSPI
		config.InboundEncKey, config.OutboundEncKey = config.OutboundEncKey, config.InboundEncKey
		config.InboundAuthKey, config.OutboundAuthKey = config.OutboundAuthKey, config.InboundAuthKey
		return config
	}
	oldPair := config(0x100, 0x200, 0x10)
	newPair := config(0x300, 0x400, 0x20)
	local, err := newESPTunnel(oldPair, nil)
	if err != nil {
		t.Fatal(err)
	}
	peerOld, _ := newESPTunnel(mirror(oldPair), nil)
	peerNew, _ := newESPTunnel(mirror(newPair), nil)
	inner := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}

	// A responder-side rekey keeps sending on the old SA until the peer uses the new one.
	if err := local.rekey(newPair, false, nil); err != nil {
		t.Fatal(err)
	}
	sealed, err := local.seal(inner)
	if err != nil || binary.BigEndian.Uint32(sealed[0:4]) != 0x200 {
		t.Fatalf("outbound before confirmation used SPI %x, want the old 0x200 (%v)", sealed[0:4], err)
	}
	fromOld, _ := peerOld.seal(inner)
	if _, err := local.open(fromOld); err != nil {
		t.Fatalf("old inbound SA stopped working during the overlap: %v", err)
	}
	fromNew, _ := peerNew.seal(inner)
	if _, err := local.open(fromNew); err != nil {
		t.Fatalf("new inbound SA rejected: %v", err)
	}
	sealed, _ = local.seal(inner)
	if binary.BigEndian.Uint32(sealed[0:4]) != 0x400 {
		t.Fatalf("outbound after the peer used the new SA has SPI %x, want 0x400", sealed[0:4])
	}
	if _, err := peerNew.open(sealed); err != nil {
		t.Fatalf("peer cannot open the new outbound SA: %v", err)
	}
	local.retire(0x100)
	fromOld, _ = peerOld.seal(inner)
	if _, err := local.open(fromOld); err == nil {
		t.Fatal("retired inbound SA still accepted packets")
	}
}
