package ike

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

// ikeSA is the state of one IKE SA the relay speaks. An IKE SA rekey (RFC
// 7296 Section 2.18) replaces it with a new one, which may reverse the roles:
// the peer that initiated the rekey is the original initiator of the new SA.
type ikeSA struct {
	suite negotiatedSuite
	keys  ikeKeys
	spii  [8]byte
	spir  [8]byte
	// originalInitiator is whether this end initiated the exchange that
	// created the SA. It decides the I flag and which half of the keys this
	// end sends with.
	originalInitiator bool
	// nextID is the next message ID in this end's own request ID space.
	nextID uint32

	// The peer's request ID space, touched only by the reader goroutine.
	lastPeerMessageID    uint32
	lastPeerResponse     []byte
	hasLastPeerMessageID bool
}

func (sa *ikeSA) sendKeys() (encryption, integrity []byte) {
	if sa.originalInitiator {
		return sa.keys.SKei, sa.keys.SKai
	}
	return sa.keys.SKer, sa.keys.SKar
}

func (sa *ikeSA) receiveKeys() (encryption, integrity []byte) {
	if sa.originalInitiator {
		return sa.keys.SKer, sa.keys.SKar
	}
	return sa.keys.SKei, sa.keys.SKai
}

// requestFlags carries the I flag only on messages of the original initiator.
func (sa *ikeSA) requestFlags() uint8 {
	if sa.originalInitiator {
		return flagInitiator
	}
	return 0
}

func (sa *ikeSA) matches(header ikeHeader) bool {
	return header.InitiatorSPI == sa.spii && header.ResponderSPI == sa.spir
}

func (sa *ikeSA) encrypt(exchange uint8, flags uint8, messageID uint32, payloads []payload) ([]byte, error) {
	encryption, integrity := sa.sendKeys()
	return encryptPayloads(ikeHeader{
		InitiatorSPI: sa.spii,
		ResponderSPI: sa.spir,
		Exchange:     exchange,
		Flags:        flags,
		MessageID:    messageID,
	}, payloads, sa.suite, encryption, integrity, nil)
}

func (sa *ikeSA) decrypt(packet []byte) (ikeHeader, []payload, error) {
	encryption, integrity := sa.receiveKeys()
	return decryptPayloads(packet, sa.suite, encryption, integrity)
}

type sessionRelay struct {
	transport   datagramTransport
	childInSPI  uint32
	childOutSPI uint32
	natt        bool
	keepalive   time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	esp    chan []byte

	mu      sync.Mutex
	lastErr error
	// sa carries all new exchanges. oldSA is an IKE SA a rekey replaced; it
	// is kept only to answer, and complete, its own DELETE.
	sa      *ikeSA
	oldSA   *ikeSA
	logger  *slog.Logger
	logName string
	// childHandler, when set, owns CHILD_SA rekeying for this IKE SA.
	childHandler childSAPeerHandler
	// pending is the single outstanding request this end initiated (RFC 7296
	// Section 2.3 window size 1), keyed by its message ID.
	pendingSA       *ikeSA
	pendingID       uint32
	pendingExchange uint8
	pending         chan []payload

	// requestMu serialises this end's requests.
	requestMu sync.Mutex
	// requestTimeouts is the RFC 7296 Section 2.1 retransmission schedule.
	requestTimeouts []time.Duration
}

// childSAPeerHandler answers CHILD_SA management requests the ePDG starts.
// Both methods run on the relay's single reader goroutine, so they must not
// wait for an IKE response.
type childSAPeerHandler interface {
	// peerCreateChildSA returns the CREATE_CHILD_SA response payloads, and
	// optionally work to run once that response has been sent.
	peerCreateChildSA(payloads []payload) ([]payload, func())
	// peerDeleteChildSA returns this end's SPIs paired with the deleted ones,
	// and whether the SA currently carrying traffic was among them.
	peerDeleteChildSA(spis []uint32) (paired []uint32, current bool)
}

var errIKERequestTimeout = errors.New("ike: request retransmissions exhausted without a response")

var defaultRequestTimeouts = []time.Duration{
	2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
}

func newSessionRelay(
	transport datagramTransport,
	suite negotiatedSuite,
	keys ikeKeys,
	initiatorSPI [8]byte,
	responderSPI [8]byte,
	nextMessageID uint32,
	natt bool,
	keepalive time.Duration,
) *sessionRelay {
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	relay := &sessionRelay{
		transport: transport,
		sa: &ikeSA{
			suite:             suite,
			keys:              keys,
			spii:              initiatorSPI,
			spir:              responderSPI,
			originalInitiator: true,
			nextID:            nextMessageID,
		},
		natt:      natt,
		keepalive: keepalive,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		esp:       make(chan []byte, 64),
		// A copy keeps tests that shorten the schedule from racing each other.
		requestTimeouts: append([]time.Duration(nil), defaultRequestTimeouts...),
	}
	go relay.run()
	return relay
}

func (relay *sessionRelay) run() {
	defer close(relay.done)
	defer close(relay.esp)
	buffer := make([]byte, 65535)
	lastKeepalive := time.Now()
	for {
		if err := relay.ctx.Err(); err != nil {
			return
		}
		n, isIKE, err := relay.transport.ReceiveSessionPacket(relay.ctx, buffer)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				if relay.natt && time.Since(lastKeepalive) >= relay.keepalive {
					if sendErr := relay.transport.SendSessionPacket(relay.ctx, []byte{0xff}, false); sendErr != nil {
						relay.fail(sendErr)
						return
					}
					lastKeepalive = time.Now()
				}
				continue
			}
			if errors.Is(err, syscall.EMSGSIZE) {
				// A connected UDP socket can report Packet Too Big on a
				// read for an earlier datagram. The socket is still usable.
				continue
			}
			relay.fail(err)
			return
		}
		packet := append([]byte(nil), buffer[:n]...)
		if isIKE {
			if err := relay.handleIKE(packet); err != nil {
				if errors.Is(err, errMismatchedSessionSPIs) {
					// A reconnect can reuse the same NAT mapping while the ePDG still
					// has packets queued for the previous IKE SA. Those packets are
					// unrelated to this authenticated session and must be discarded;
					// treating one as fatal tears down the newly established CHILD_SA.
					continue
				}
				relay.fail(err)
				return
			}
			continue
		}
		if len(packet) == 1 && packet[0] == 0xff {
			// Peer NAT keepalive.
			continue
		}
		if len(packet) < 8 {
			// Unauthenticated network input must not tear down the session.
			continue
		}
		select {
		case relay.esp <- packet:
		default:
			// Keep the sole socket reader available for IKE/DPD if the
			// data-plane consumer falls behind.
		case <-relay.ctx.Done():
			return
		}
	}
}

var errMismatchedSessionSPIs = errors.New("ike: session packet has mismatched SPIs")

// Peer-requested teardown is a distinct runtime outcome from a local
// protocol/transport failure. Keep these sentinels stable so the orchestrator
// and logs can report an ePDG DELETE accurately.
var (
	ErrPeerDeletedIKESA   = errors.New("ike: peer deleted IKE SA")
	ErrPeerDeletedChildSA = errors.New("ike: peer deleted CHILD_SA")
	errPeerDeletedIKESA   = ErrPeerDeletedIKESA
	errPeerDeletedChildSA = ErrPeerDeletedChildSA
)

func (relay *sessionRelay) handleIKE(packet []byte) error {
	header, _, err := parseIKEPacket(packet)
	if err != nil {
		return err
	}
	relay.mu.Lock()
	sa, oldSA := relay.sa, relay.oldSA
	relay.mu.Unlock()
	switch {
	case sa.matches(header):
	case oldSA != nil && oldSA.matches(header):
		sa = oldSA
	default:
		return errMismatchedSessionSPIs
	}
	if header.Flags&flagResponse != 0 {
		relay.deliverResponse(sa, header, packet)
		return nil
	}
	if sa.hasLastPeerMessageID {
		// The peer owns an independent, monotonically increasing message-ID
		// space (RFC 7296 Section 2.2). Replaying the cached response is
		// required for a retransmission of the newest request; anything older
		// has already been answered and must be dropped, or a replayed DELETE
		// can tear down a healthy SA long after the fact.
		switch {
		case header.MessageID == sa.lastPeerMessageID:
			return relay.transport.SendSessionPacket(relay.ctx, sa.lastPeerResponse, true)
		case header.MessageID < sa.lastPeerMessageID:
			return nil
		}
	}
	decryptedHeader, payloads, err := sa.decrypt(packet)
	if err != nil {
		return err
	}
	logger, logName := relay.loggerFor()
	if logger != nil && (header.Exchange != exchangeInformational || len(payloads) > 0) {
		// An empty INFORMATIONAL is liveness checking; everything else the
		// ePDG starts changes the SA set and is worth a journal line.
		logger.Info("VoWiFi IKE peer request",
			"category", "vowifi",
			"event", "ike_peer_request",
			"tunnel", logName,
			"exchange", header.Exchange,
			"message_id", header.MessageID,
			"payloads", payloadTypeNames(payloads),
			"replaced_ike_sa", sa == oldSA,
		)
	}
	if sa == oldSA {
		return relay.handleReplacedSARequest(sa, decryptedHeader, payloads)
	}
	handler := relay.peerHandler()
	if header.Exchange == exchangeCreateChildSA {
		response := []payload{makeNotify(notifyNoAdditionalSAs, nil)}
		var afterSend func()
		if handler != nil {
			response, afterSend = handler.peerCreateChildSA(payloads)
		}
		if err := relay.sendPeerResponse(sa, decryptedHeader, response); err != nil {
			return err
		}
		if afterSend != nil {
			afterSend()
		}
		return nil
	}
	if header.Exchange != exchangeInformational {
		// RFC 7296 permits an endpoint to ignore a request it cannot process.
		// Do not kill a healthy SA just because an ePDG asks for an extension we
		// do not implement.
		return nil
	}

	deleteProtocol, deletePayload := classifyPeerDelete(payloads)
	var responsePayloads []payload
	if deleteProtocol == peerDeleteESP && handler != nil {
		// After a rekey the peer deletes the SA pair it replaced. That is the
		// normal end of the exchange, not a teardown of the tunnel.
		paired, current := handler.peerDeleteChildSA(deletedSPIs(deletePayload))
		if !current {
			if len(paired) > 0 {
				responsePayloads = []payload{{Type: payloadDelete, Body: espDeleteBody(paired)}}
			}
			return relay.sendPeerResponse(sa, decryptedHeader, responsePayloads)
		}
	}
	if deleteProtocol == peerDeleteESP {
		responsePayloads = []payload{{Type: payloadDelete, Body: relay.espDeleteResponseBody(deletePayload)}}
	}
	if err := relay.sendPeerResponse(sa, decryptedHeader, responsePayloads); err != nil {
		return err
	}
	switch deleteProtocol {
	case peerDeleteIKE:
		return errPeerDeletedIKESA
	case peerDeleteESP:
		return errPeerDeletedChildSA
	default:
		return nil
	}
}

// handleReplacedSARequest answers a request on an IKE SA a rekey replaced.
// Its CHILD_SAs moved to the new IKE SA, so the only meaningful request is the
// DELETE that retires it; that ends the old SA, not the tunnel.
func (relay *sessionRelay) handleReplacedSARequest(sa *ikeSA, header ikeHeader, payloads []payload) error {
	var response []payload
	if header.Exchange == exchangeCreateChildSA {
		response = []payload{makeNotify(notifyNoAdditionalSAs, nil)}
	}
	if err := relay.sendPeerResponse(sa, header, response); err != nil {
		return err
	}
	if kind, _ := classifyPeerDelete(payloads); kind == peerDeleteIKE {
		relay.retireIKESA(sa)
	}
	return nil
}

// sendPeerResponse encrypts, sends, and caches one responder response. The
// cache is populated only after the socket accepted the packet so a
// retransmission can safely replay the exact bytes.
func (relay *sessionRelay) sendPeerResponse(sa *ikeSA, header ikeHeader, payloads []payload) error {
	response, err := sa.encrypt(header.Exchange, sa.requestFlags()|flagResponse, header.MessageID, payloads)
	if err != nil {
		return err
	}
	if err := relay.transport.SendSessionPacket(relay.ctx, response, true); err != nil {
		return err
	}
	sa.lastPeerMessageID = header.MessageID
	sa.lastPeerResponse = append(sa.lastPeerResponse[:0], response...)
	sa.hasLastPeerMessageID = true
	return nil
}

// currentIKESA returns the IKE SA new exchanges use.
func (relay *sessionRelay) currentIKESA() *ikeSA {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.sa
}

// installIKESA makes a rekeyed IKE SA current and returns the one it
// replaced, which stays reachable until retireIKESA.
func (relay *sessionRelay) installIKESA(next *ikeSA) *ikeSA {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	previous := relay.sa
	relay.oldSA = previous
	relay.sa = next
	return previous
}

func (relay *sessionRelay) retireIKESA(sa *ikeSA) {
	relay.mu.Lock()
	if relay.oldSA == sa {
		relay.oldSA = nil
	}
	relay.mu.Unlock()
}

// requestPending reports whether this end is waiting for a response.
func (relay *sessionRelay) requestPending() bool {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.pending != nil
}

const (
	peerDeleteNone uint8 = iota
	peerDeleteIKE        = protocolIKE
	peerDeleteESP        = protocolESP
)

// classifyPeerDelete returns only well-formed IKE/ESP DELETE requests. A
// NOTIFY, an unknown payload, or a malformed DELETE still receives an empty
// INFORMATIONAL response and leaves the session alive.
func classifyPeerDelete(payloads []payload) (uint8, payload) {
	for _, item := range payloads {
		if item.Type != payloadDelete || len(item.Body) < 4 {
			continue
		}
		protocol := item.Body[0]
		spiSize := int(item.Body[1])
		count := int(binary.BigEndian.Uint16(item.Body[2:4]))
		if protocol == protocolIKE {
			if spiSize == 0 && count == 0 && len(item.Body) == 4 {
				return peerDeleteIKE, item
			}
			continue
		}
		if protocol == protocolESP && spiSize == 4 && count > 0 &&
			len(item.Body) == 4+spiSize*count {
			return peerDeleteESP, item
		}
	}
	return peerDeleteNone, payload{}
}

// deletedSPIs lists the SPIs of a DELETE payload classifyPeerDelete accepted.
func deletedSPIs(item payload) []uint32 {
	count := int(binary.BigEndian.Uint16(item.Body[2:4]))
	spis := make([]uint32, 0, count)
	for index := 0; index < count; index++ {
		offset := 4 + 4*index
		spis = append(spis, binary.BigEndian.Uint32(item.Body[offset:offset+4]))
	}
	return spis
}

func espDeleteBody(spis []uint32) []byte {
	body := make([]byte, 4+4*len(spis))
	body[0] = protocolESP
	body[1] = 4
	binary.BigEndian.PutUint16(body[2:4], uint16(len(spis)))
	for index, spi := range spis {
		binary.BigEndian.PutUint32(body[4+4*index:], spi)
	}
	return body
}

// setLogger is called after the reader goroutine started, hence the lock.
func (relay *sessionRelay) setLogger(logger *slog.Logger, name string) {
	relay.mu.Lock()
	relay.logger = logger
	relay.logName = name
	relay.mu.Unlock()
}

func (relay *sessionRelay) loggerFor() (*slog.Logger, string) {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.logger, relay.logName
}

func (relay *sessionRelay) setChildHandler(handler childSAPeerHandler) {
	relay.mu.Lock()
	relay.childHandler = handler
	relay.mu.Unlock()
}

func (relay *sessionRelay) peerHandler() childSAPeerHandler {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.childHandler
}

// setChildSPIs records the SA pair that now carries traffic, so a DELETE of
// it is answered with the right SPI.
func (relay *sessionRelay) setChildSPIs(inbound, outbound uint32) {
	relay.mu.Lock()
	relay.childInSPI = inbound
	relay.childOutSPI = outbound
	relay.mu.Unlock()
}

func (relay *sessionRelay) allocateMessageID(sa *ikeSA) uint32 {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	id := sa.nextID
	sa.nextID++
	return id
}

// request runs one exchange this end initiates and returns the decrypted
// response payloads. The request is retransmitted unchanged on the RFC 7296
// Section 2.1 schedule; running out of retransmissions means the IKE SA is
// no longer usable.
func (relay *sessionRelay) request(ctx context.Context, exchange uint8, payloads []payload) ([]payload, error) {
	return relay.requestOn(ctx, nil, exchange, payloads)
}

// requestOn runs the exchange on a given IKE SA; nil means the current one.
func (relay *sessionRelay) requestOn(ctx context.Context, sa *ikeSA, exchange uint8, payloads []payload) ([]payload, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	relay.requestMu.Lock()
	defer relay.requestMu.Unlock()
	if sa == nil {
		sa = relay.currentIKESA()
	}
	messageID := relay.allocateMessageID(sa)
	packet, err := sa.encrypt(exchange, sa.requestFlags(), messageID, payloads)
	if err != nil {
		return nil, err
	}
	responses := make(chan []payload, 1)
	relay.mu.Lock()
	relay.pendingSA = sa
	relay.pendingID = messageID
	relay.pendingExchange = exchange
	relay.pending = responses
	relay.mu.Unlock()
	defer func() {
		relay.mu.Lock()
		relay.pending = nil
		relay.mu.Unlock()
	}()
	for _, timeout := range relay.requestTimeouts {
		if err := relay.transport.SendSessionPacket(ctx, packet, true); err != nil {
			return nil, err
		}
		timer := time.NewTimer(timeout)
		select {
		case response := <-responses:
			timer.Stop()
			return response, nil
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-relay.done:
			timer.Stop()
			return nil, relay.terminalError()
		}
	}
	return nil, errIKERequestTimeout
}

// deliverResponse hands the response to the outstanding request, if any.
// Anything else - a duplicate, a late answer to a request that gave up, or a
// response that does not authenticate - is dropped.
func (relay *sessionRelay) deliverResponse(sa *ikeSA, header ikeHeader, packet []byte) {
	relay.mu.Lock()
	responses := relay.pending
	matches := responses != nil &&
		sa == relay.pendingSA &&
		header.MessageID == relay.pendingID &&
		header.Exchange == relay.pendingExchange &&
		// A response carries the I flag exactly when the requester does not.
		(header.Flags&flagInitiator != 0) != sa.originalInitiator
	relay.mu.Unlock()
	if !matches {
		return
	}
	_, payloads, err := sa.decrypt(packet)
	if err != nil {
		return
	}
	select {
	case responses <- payloads:
	default:
	}
}

func (relay *sessionRelay) espDeleteResponseBody(request payload) []byte {
	relay.mu.Lock()
	spi := relay.childInSPI
	relay.mu.Unlock()
	if spi == 0 && len(request.Body) >= 8 && request.Body[1] == 4 {
		// Keep source compatibility for older relay callers that did not pass
		// CHILD_SA SPIs: echo the requested SPI as a safe fallback.
		spi = binary.BigEndian.Uint32(request.Body[4:8])
	}
	body := []byte{protocolESP, 4, 0, 1, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(body[4:], spi)
	return body
}

func (relay *sessionRelay) fail(err error) {
	relay.mu.Lock()
	if relay.lastErr == nil {
		relay.lastErr = err
	}
	relay.mu.Unlock()
	relay.cancel()
}

func (relay *sessionRelay) SendESP(ctx context.Context, packet []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-relay.done:
		return relay.terminalError()
	default:
	}
	return relay.transport.SendSessionPacket(ctx, packet, false)
}

func (relay *sessionRelay) ReceiveESP(ctx context.Context, buffer []byte) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case packet, ok := <-relay.esp:
		if !ok {
			return 0, relay.terminalError()
		}
		if len(packet) > len(buffer) {
			return 0, errors.New("ike: ESP receive buffer is too small")
		}
		copy(buffer, packet)
		return len(packet), nil
	}
}

func (relay *sessionRelay) terminalError() error {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.lastErr != nil {
		return relay.lastErr
	}
	return net.ErrClosed
}

func (relay *sessionRelay) Close() error {
	relay.cancel()
	// ReceiveSessionPacket implementations normally observe the canceled
	// context through a short read deadline. Close the transport as an explicit
	// wake-up as well: a socket implementation that is stuck in Read must not
	// hold teardown (and the associated TUN interface) indefinitely.
	transportErr := relay.transport.Close()
	<-relay.done
	return errors.Join(relay.terminalErrorIfFailure(), transportErr)
}

func (relay *sessionRelay) CloseWithDelete(ctx context.Context) error {
	deleteErr := relay.sendIKEDelete(ctx)
	return errors.Join(deleteErr, relay.Close())
}

func (relay *sessionRelay) sendIKEDelete(ctx context.Context) error {
	sa := relay.currentIKESA()
	return sendIKESADelete(ctx, relay.transport, sa, relay.allocateMessageID(sa))
}

func sendIKESADelete(
	ctx context.Context,
	transport datagramTransport,
	sa *ikeSA,
	messageID uint32,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		// Teardown is often called with the operation context already canceled.
		// Give the protocol-level release a short independent chance to leave.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), time.Second)
		defer cancel()
	}
	request, err := sa.encrypt(exchangeInformational, sa.requestFlags(), messageID, []payload{{
		Type: payloadDelete,
		Body: []byte{protocolIKE, 0, 0, 0},
	}})
	if err != nil {
		return fmt.Errorf("ike: build IKE SA delete: %w", err)
	}
	if err := transport.SendSessionPacket(ctx, request, true); err != nil {
		return fmt.Errorf("ike: send IKE SA delete: %w", err)
	}
	return nil
}

func (relay *sessionRelay) terminalErrorIfFailure() error {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.lastErr
}

var _ NATTPacketRelay = (*sessionRelay)(nil)
