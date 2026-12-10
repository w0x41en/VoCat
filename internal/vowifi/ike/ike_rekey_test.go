package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// peerSends encrypts a message as the ePDG on the given IKE SA.
func peerSends(t *testing.T, sa *ikeSA, exchange, flags uint8, messageID uint32, payloads []payload) []byte {
	t.Helper()
	encryption, integrity := sa.receiveKeys()
	packet, err := encryptPayloads(ikeHeader{
		InitiatorSPI: sa.spii,
		ResponderSPI: sa.spir,
		Exchange:     exchange,
		Flags:        flags,
		MessageID:    messageID,
	}, payloads, sa.suite, encryption, integrity, nil)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

// peerReceives decrypts, as the ePDG, the next IKE message this end sent.
func peerReceives(t *testing.T, transport *fakeSessionTransport, sa *ikeSA) (ikeHeader, []payload) {
	t.Helper()
	select {
	case sent := <-transport.sent:
		encryption, integrity := sa.sendKeys()
		header, payloads, err := decryptPayloads(sent.data, sa.suite, encryption, integrity)
		if err != nil {
			t.Fatalf("decrypt message on IKE SA %x/%x: %v", sa.spii, sa.spir, err)
		}
		return header, payloads
	case <-time.After(2 * time.Second):
		t.Fatal("no IKE message was sent")
		return ikeHeader{}, nil
	}
}

func ikeSAPayload(t *testing.T, number uint8, spi [8]byte, transforms []transform) payload {
	t.Helper()
	body, err := marshalProposals([]proposal{{Number: number, Protocol: protocolIKE, SPI: spi[:], Transforms: transforms}})
	if err != nil {
		t.Fatal(err)
	}
	return payload{Type: payloadSA, Body: body}
}

func TestPeerIKESARekeyMovesTheSessionOntoTheNewSA(t *testing.T) {
	fixture := newRekeyFixture(t)
	oldSA := fixture.relay.currentIKESA()
	oldSuite := oldSA.suite
	peer, err := newDHExchange(dhMODP1024, bytes.NewReader(bytes.Repeat([]byte{0x31}, 256)))
	if err != nil {
		t.Fatal(err)
	}
	peerSPI := [8]byte{0xe1, 2, 3, 4, 5, 6, 7, 8}
	peerNonce := bytes.Repeat([]byte{0x41}, 32)
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, oldSA, exchangeCreateChildSA, 0, 50, []payload{
		ikeSAPayload(t, 2, peerSPI, ikeSuiteTransforms(oldSuite, dhMODP1024)),
		{Type: payloadNonce, Body: peerNonce},
		{Type: payloadKE, Body: keyExchangeBody(dhMODP1024, peer.Public)},
	})}

	header, response := peerReceives(t, fixture.transport, oldSA)
	if header.MessageID != 50 || header.Flags != flagInitiator|flagResponse {
		t.Fatalf("IKE rekey response header = %#v, want it on the old SA", header)
	}
	saPayload, err := onePayload(response, payloadSA)
	if err != nil {
		t.Fatalf("IKE rekey response = %v", payloadTypeNames(response))
	}
	chosen, _ := parseProposals(saPayload.Body)
	if len(chosen) != 1 || chosen[0].Protocol != protocolIKE || chosen[0].Number != 2 || len(chosen[0].SPI) != 8 {
		t.Fatalf("IKE rekey response proposal = %#v", chosen)
	}
	var ourSPI [8]byte
	copy(ourSPI[:], chosen[0].SPI)
	ourNonce, _ := onePayload(response, payloadNonce)
	ke, _ := onePayload(response, payloadKE)
	shared, err := peer.shared(ke.Body[4:])
	if err != nil {
		t.Fatal(err)
	}
	wantKeys, err := deriveRekeyedIKEKeys(oldSuite, fixture.keys.SKd, oldSuite, shared, peerNonce, ourNonce.Body, peerSPI, ourSPI)
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for fixture.relay.currentIKESA() == oldSA && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	newSA := fixture.relay.currentIKESA()
	if newSA == oldSA || newSA.spii != peerSPI || newSA.spir != ourSPI || newSA.originalInitiator {
		t.Fatalf("current IKE SA = %#v, want the peer-initiated one", newSA)
	}
	if !bytes.Equal(newSA.keys.SKd, wantKeys.SKd) || !bytes.Equal(newSA.keys.SKer, wantKeys.SKer) {
		t.Fatal("new IKE SA keys are not SKEYSEED = prf(SK_d old, g^ir | Ni | Nr) expanded with the new SPIs")
	}

	// The peer is now the original initiator: its requests carry the I flag
	// and our answers do not.
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, newSA, exchangeInformational, flagInitiator, 0, nil)}
	header, _ = peerReceives(t, fixture.transport, newSA)
	if header.MessageID != 0 || header.Flags != flagResponse {
		t.Fatalf("DPD response on the new SA = %#v", header)
	}

	// Deleting the replaced IKE SA must not end the tunnel.
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, oldSA, exchangeInformational, 0, 51,
		[]payload{{Type: payloadDelete, Body: []byte{protocolIKE, 0, 0, 0}}})}
	header, _ = peerReceives(t, fixture.transport, oldSA)
	if header.MessageID != 51 {
		t.Fatalf("old IKE SA DELETE response = %#v", header)
	}
	select {
	case <-fixture.relay.done:
		t.Fatalf("deleting the replaced IKE SA tore the tunnel down: %v", fixture.relay.terminalError())
	case <-time.After(30 * time.Millisecond):
	}
	fixture.relay.mu.Lock()
	retired := fixture.relay.oldSA == nil
	fixture.relay.mu.Unlock()
	if !retired {
		t.Fatal("replaced IKE SA was not retired after its DELETE")
	}

	// A CHILD_SA rekey now runs on the new SA and derives from its SK_d.
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekey(context.Background()) }()
	header, request := peerReceives(t, fixture.transport, newSA)
	if header.Exchange != exchangeCreateChildSA || header.MessageID != 0 || header.Flags != 0 {
		t.Fatalf("CHILD_SA rekey on the new SA = %#v, want message 0 without the I flag", header)
	}
	nonce, _ := onePayload(request, payloadNonce)
	responderNonce := bytes.Repeat([]byte{0x52}, 32)
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, newSA, exchangeCreateChildSA, flagInitiator|flagResponse, 0, []payload{
		espSA(t, 1, 0x0c0ffee0, testESPTransforms()),
		{Type: payloadNonce, Body: responderNonce},
		dualStackTrafficSelectors(payloadTSi),
		dualStackTrafficSelectors(payloadTSr),
	})}
	header, _ = peerReceives(t, fixture.transport, newSA)
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, newSA, exchangeInformational, flagInitiator|flagResponse, header.MessageID, nil)}
	if err := <-done; err != nil {
		t.Fatalf("CHILD_SA rekey after the IKE SA rekey: %v", err)
	}
	stream, err := prfPlus(oldSuite, wantKeys.SKd, append(append([]byte(nil), nonce.Body...), responderNonce...), 16)
	if err != nil {
		t.Fatal(err)
	}
	rekeys, _, _ := fixture.rekeyer.snapshot()
	if len(rekeys) != 1 || !bytes.Equal(rekeys[0].OutboundEncKey, stream) {
		t.Fatal("CHILD_SA rekey after the IKE SA rekey did not use the new SK_d")
	}
}

func TestIKESARekeyInitiatorReplacesAndDeletesOldSA(t *testing.T) {
	fixture := newRekeyFixture(t)
	oldSA := fixture.relay.currentIKESA()
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekeyIKE(context.Background()) }()

	header, request := peerReceives(t, fixture.transport, oldSA)
	if header.Exchange != exchangeCreateChildSA || header.MessageID != 9 || header.Flags != flagInitiator {
		t.Fatalf("IKE rekey request header = %#v", header)
	}
	if _, isRekey := rekeySPI(request); isRekey || !isIKERekeyRequest(request) {
		t.Fatalf("IKE rekey request = %v", payloadTypeNames(request))
	}
	saPayload, _ := onePayload(request, payloadSA)
	offers, _ := parseProposals(saPayload.Body)
	var ourSPI [8]byte
	copy(ourSPI[:], offers[0].SPI)
	nonce, _ := onePayload(request, payloadNonce)
	ke, err := onePayload(request, payloadKE)
	if err != nil {
		t.Fatal("IKE rekey request has no KE")
	}
	peer, _ := newDHExchange(dhMODP1024, bytes.NewReader(bytes.Repeat([]byte{0x33}, 256)))
	shared, err := peer.shared(ke.Body[4:])
	if err != nil {
		t.Fatal(err)
	}
	peerSPI := [8]byte{0xf1, 1, 1, 1, 1, 1, 1, 1}
	responderNonce := bytes.Repeat([]byte{0x44}, 32)
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, oldSA, exchangeCreateChildSA, flagResponse, 9, []payload{
		ikeSAPayload(t, 1, peerSPI, ikeSuiteTransforms(oldSA.suite, dhMODP1024)),
		{Type: payloadNonce, Body: responderNonce},
		{Type: payloadKE, Body: keyExchangeBody(dhMODP1024, peer.Public)},
	})}

	header, deletePayloads := peerReceives(t, fixture.transport, oldSA)
	if header.Exchange != exchangeInformational || header.MessageID != 10 {
		t.Fatalf("old IKE SA DELETE header = %#v", header)
	}
	if kind, _ := classifyPeerDelete(deletePayloads); kind != peerDeleteIKE {
		t.Fatalf("old IKE SA DELETE payloads = %v", payloadTypeNames(deletePayloads))
	}
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, oldSA, exchangeInformational, flagResponse, 10, nil)}
	if err := <-done; err != nil {
		t.Fatalf("rekeyIKE() error = %v", err)
	}
	newSA := fixture.relay.currentIKESA()
	wantKeys, _ := deriveRekeyedIKEKeys(oldSA.suite, fixture.keys.SKd, oldSA.suite, shared, nonce.Body, responderNonce, ourSPI, peerSPI)
	if newSA.spii != ourSPI || newSA.spir != peerSPI || !newSA.originalInitiator || !bytes.Equal(newSA.keys.SKai, wantKeys.SKai) {
		t.Fatalf("new IKE SA = %#v", newSA)
	}
	if suite, skd, _ := fixture.manager.ikeParameters(); suite != newSA.suite || !bytes.Equal(skd, wantKeys.SKd) {
		t.Fatal("CHILD_SA key derivation still points at the old IKE SA")
	}
	// The new SA starts its own message-ID space.
	if err := fixture.relay.sendIKEDelete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if header, _ := peerReceives(t, fixture.transport, newSA); header.MessageID != 0 || header.Flags != flagInitiator {
		t.Fatalf("closing DELETE on the new SA = %#v", header)
	}
}

func TestIKESARekeyRefusalKeepsTheSAInUse(t *testing.T) {
	fixture := newRekeyFixture(t)
	oldSA := fixture.relay.currentIKESA()
	done := make(chan error, 1)
	go func() { done <- fixture.manager.rekeyIKE(context.Background()) }()
	header, _ := peerReceives(t, fixture.transport, oldSA)
	fixture.transport.incoming <- fakeSessionPacket{ike: true, data: peerSends(t, oldSA, exchangeCreateChildSA, flagResponse, header.MessageID,
		[]payload{makeNotify(notifyNoAdditionalSAs, nil)})}
	if err := <-done; !errors.Is(err, errIKERekeyRefused) {
		t.Fatalf("rekeyIKE() error = %v, want errIKERekeyRefused", err)
	}
	if fixture.relay.currentIKESA() != oldSA {
		t.Fatal("a refused IKE SA rekey replaced the SA")
	}
}

func TestPeerIKESARekeyCannotDowngradeIntegrity(t *testing.T) {
	current := negotiatedSuite{
		EncryptionID: encryptionAESCBC, EncryptionBits: 128,
		PRFID: prfHMACSHA256, IntegrityID: integrityHMACSHA256_128, DHID: dhMODP2048,
	}
	sha1Only := proposal{Number: 1, Protocol: protocolIKE, SPI: []byte{1, 2, 3, 4, 5, 6, 7, 8}, Transforms: []transform{
		{Type: transformEncryption, ID: encryptionAESCBC, KeyLength: 128},
		{Type: transformPRF, ID: prfHMACSHA1},
		{Type: transformIntegrity, ID: integrityHMACSHA1_96},
		{Type: transformDH, ID: dhMODP2048},
	}}
	if _, _, _, ok := chooseIKEProposal([]proposal{sha1Only}, dhMODP2048, current); ok {
		t.Fatal("an IKE SA rekey accepted SHA-1 in place of SHA-256")
	}
	both := sha1Only
	both.Transforms = append(append([]transform(nil), sha1Only.Transforms...),
		transform{Type: transformPRF, ID: prfHMACSHA256},
		transform{Type: transformIntegrity, ID: integrityHMACSHA256_128},
	)
	_, spi, suite, ok := chooseIKEProposal([]proposal{both}, dhMODP2048, current)
	if !ok || suite != current || binary.BigEndian.Uint64(spi[:]) != 0x0102030405060708 {
		t.Fatalf("chooseIKEProposal() = %#v, %t; want the current suite", suite, ok)
	}
}
