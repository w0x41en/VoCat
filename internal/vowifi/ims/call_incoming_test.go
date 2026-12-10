package ims

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"vocat/internal/vowifi"
)

type fakeMediaTunnel struct {
	mu       sync.Mutex
	allowed  []string
	released []string
}

func (*fakeMediaTunnel) Evidence() vowifi.TunnelEvidence { return vowifi.TunnelEvidence{} }
func (*fakeMediaTunnel) Close(context.Context) error     { return nil }
func (tunnel *fakeMediaTunnel) AllowMediaPeer(_ context.Context, peer net.IP) (func(), error) {
	tunnel.mu.Lock()
	tunnel.allowed = append(tunnel.allowed, peer.String())
	tunnel.mu.Unlock()
	return func() {
		tunnel.mu.Lock()
		tunnel.released = append(tunnel.released, peer.String())
		tunnel.mu.Unlock()
	}, nil
}

type responseLog struct {
	mu    sync.Mutex
	items []string
}

func (log *responseLog) respond(response []byte) error {
	log.mu.Lock()
	log.items = append(log.items, string(response))
	log.mu.Unlock()
	return nil
}

func (log *responseLog) all() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string(nil), log.items...)
}

func incomingTestSession(t *testing.T, tunnel vowifi.TunnelSession) *Session {
	t.Helper()
	client, peer := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
	return &Session{
		fromTag: "local-tag", calls: make(map[string]*imsCall), conn: client,
		identity: identitySet{user: "subscriber"}, transport: "udp",
		request: vowifi.IMSRequest{Tunnel: tunnel},
	}
}

func incomingRequest(t *testing.T, method string, cseq string, extra []string, body string) *sipRequest {
	t.Helper()
	lines := []string{
		method + " sip:subscriber@example.test SIP/2.0",
		"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-" + strings.ToLower(method) + strings.ReplaceAll(cseq, " ", ""),
		"Record-Route: <sip:scscf.example.test;lr>",
		"Record-Route: <sip:pcscf.example.test;lr>",
		"From: <tel:+447700900001>;tag=remote",
		"To: <sip:subscriber@example.test>",
		"Call-ID: incoming-call@example.test",
		"CSeq: " + cseq,
		"Contact: <sip:caller@192.0.2.10:5060>",
	}
	lines = append(lines, extra...)
	if body != "" {
		lines = append(lines, "Content-Type: application/sdp")
	}
	lines = append(lines, fmt.Sprintf("Content-Length: %d", len(body)), "", body)
	packet, err := parseSIPPacket([]byte(strings.Join(lines, "\r\n")))
	if err != nil || packet.Request == nil {
		t.Fatalf("parse %s: %v", method, err)
	}
	return packet.Request
}

func gatewayOffer(t *testing.T) (string, *net.UDPConn) {
	t.Helper()
	gateway, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	port := gateway.LocalAddr().(*net.UDPAddr).Port
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n", port), gateway
}

func TestIncomingRingingCarriesRecordRouteContactAndDedupesRetransmission(t *testing.T) {
	session := incomingTestSession(t, nil)
	log := &responseLog{}
	invite := incomingRequest(t, "INVITE", "7 INVITE", nil, "")
	session.handleSIPRequest(invite, log.respond)
	session.handleSIPRequest(incomingRequest(t, "INVITE", "7 INVITE", nil, ""), log.respond)
	responses := log.all()
	if len(responses) != 2 || responses[0] != responses[1] {
		t.Fatalf("retransmitted INVITE was not answered with the same 180: %q", responses)
	}
	ringing := responses[0]
	for _, want := range []string{
		"SIP/2.0 180 Ringing", "Record-Route: <sip:scscf.example.test;lr>\r\nRecord-Route: <sip:pcscf.example.test;lr>",
		"Contact: <sip:subscriber@pipe;transport=udp>", incomingCallAllow,
	} {
		if !strings.Contains(ringing, want) {
			t.Fatalf("180 lacks %q:\n%s", want, ringing)
		}
	}
	if strings.Contains(ringing, "RSeq") || strings.Contains(ringing, "application/sdp") {
		t.Fatalf("unreliable 180 carried RSeq or SDP:\n%s", ringing)
	}
	if calls := session.Calls(); len(calls) != 1 {
		t.Fatalf("retransmission created another call: %#v", calls)
	}
}

func TestReliableRingingWaitsForPRACKAndRoutesMediaOnAnswer(t *testing.T) {
	tunnel := &fakeMediaTunnel{}
	session := incomingTestSession(t, tunnel)
	log := &responseLog{}
	offer, gateway := gatewayOffer(t)
	session.handleSIPRequest(incomingRequest(t, "INVITE", "1 INVITE", []string{"Supported: timer", "Require: 100rel, precondition"}, offer), log.respond)
	responses := log.all()
	if len(responses) != 1 {
		t.Fatalf("responses = %q", responses)
	}
	ringing := responses[0]
	if !strings.Contains(ringing, "Require: 100rel") || !strings.Contains(ringing, "RSeq: ") || !strings.Contains(ringing, "m=audio ") {
		t.Fatalf("reliable 180 lacks 100rel, RSeq or the SDP answer:\n%s", ringing)
	}
	rseq := headerValue(ringing, "RSeq")

	answered := make(chan error, 1)
	go func() {
		_, err := session.AnswerCall(context.Background(), "incoming-call@example.test")
		answered <- err
	}()
	select {
	case err := <-answered:
		t.Fatalf("answer did not wait for PRACK: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	session.handleSIPRequest(incomingRequest(t, "PRACK", "2 PRACK", []string{"RAck: 999 1 INVITE"}, ""), log.respond)
	if last := log.all()[len(log.all())-1]; !strings.HasPrefix(last, "SIP/2.0 481") {
		t.Fatalf("PRACK with a wrong RSeq got %q", last)
	}
	session.handleSIPRequest(incomingRequest(t, "PRACK", "3 PRACK", []string{"RAck: " + rseq + " 1 INVITE"}, ""), log.respond)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	var ok string
	for _, response := range log.all() {
		if strings.HasPrefix(response, "SIP/2.0 200 OK") && strings.Contains(response, "CSeq: 1 INVITE") {
			ok = response
		}
	}
	if ok == "" || strings.Contains(ok, "application/sdp") || !strings.Contains(ok, "Record-Route: <sip:scscf.example.test;lr>") {
		t.Fatalf("200 after a reliable 180 must keep Record-Route and not repeat the SDP answer:\n%s", ok)
	}

	_ = gateway.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 512)
	if count, _, err := gateway.ReadFromUDP(buffer); err != nil || count != 12+rtpPacketSamples {
		t.Fatalf("no keepalive RTP reached the media gateway: %d %v", count, err)
	}
	session.handleSIPRequest(incomingRequest(t, "ACK", "1 ACK", nil, ""), log.respond)
	session.handleSIPRequest(incomingRequest(t, "BYE", "4 BYE", nil, ""), log.respond)
	tunnel.mu.Lock()
	defer tunnel.mu.Unlock()
	if len(tunnel.allowed) != 1 || tunnel.allowed[0] != "127.0.0.1" || len(tunnel.released) != 1 {
		t.Fatalf("media route allowed %q released %q", tunnel.allowed, tunnel.released)
	}
}

func TestAnswerRetransmits200UntilACK(t *testing.T) {
	session := incomingTestSession(t, nil)
	log := &responseLog{}
	offer, _ := gatewayOffer(t)
	session.handleSIPRequest(incomingRequest(t, "INVITE", "1 INVITE", nil, offer), log.respond)
	if _, err := session.AnswerCall(context.Background(), "incoming-call@example.test"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1700 * time.Millisecond) // T1 0.5s, then 1s: two retransmissions
	count200 := func() int {
		count := 0
		for _, response := range log.all() {
			if strings.HasPrefix(response, "SIP/2.0 200 OK") {
				count++
			}
		}
		return count
	}
	if got := count200(); got != 3 {
		t.Fatalf("200 OK sent %d times before ACK, want 3", got)
	}
	session.handleSIPRequest(incomingRequest(t, "ACK", "1 ACK", nil, ""), log.respond)
	before := count200()
	time.Sleep(2200 * time.Millisecond)
	if after := count200(); after != before {
		t.Fatalf("200 OK retransmitted after ACK: %d -> %d", before, after)
	}
	if calls := session.Calls(); len(calls) != 1 || calls[0].State != "active" {
		t.Fatalf("calls = %#v", calls)
	}
}

func headerValue(message, name string) string {
	for _, line := range strings.Split(message, "\r\n") {
		if strings.HasPrefix(line, name+": ") {
			return strings.TrimSpace(strings.TrimPrefix(line, name+": "))
		}
	}
	return ""
}
