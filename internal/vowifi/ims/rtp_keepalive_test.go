package ims

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestKeepaliveSendsSilenceWhileUplinkIsIdle(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	port := peer.LocalAddr().(*net.UDPAddr).Port
	offer := fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n", port)
	if err := media.configureRemote([]byte(offer)); err != nil {
		t.Fatal(err)
	}
	if ip := media.remoteIP(); !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("remoteIP = %v", ip)
	}
	media.ensureKeepalive()
	media.ensureKeepalive() // second call must not start a second sender

	buffer := make([]byte, 2048)
	var stamps []time.Time
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) && len(stamps) < 3 {
		_ = peer.SetReadDeadline(deadline)
		count, _, err := peer.ReadFromUDP(buffer)
		if err != nil {
			break
		}
		if count != 12+rtpPacketSamples || buffer[1]&0x7f != 8 {
			t.Fatalf("keepalive packet = %d bytes, PT %d", count, buffer[1]&0x7f)
		}
		for _, sample := range buffer[12:count] {
			if sample != linearToALaw(0) {
				t.Fatalf("keepalive payload is not A-law silence")
			}
		}
		stamps = append(stamps, time.Now())
	}
	if len(stamps) < 3 {
		t.Fatalf("got %d keepalive frames in 1.5s, want an immediate frame plus periodic fill", len(stamps))
	}
	if gap := stamps[2].Sub(stamps[1]); gap < 300*time.Millisecond {
		t.Fatalf("keepalive frames %v apart, want roughly one per %v", gap, rtpKeepaliveTick)
	}
}

func TestAnswerSDPMirrorsQoSPreconditions(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	offer := strings.Join([]string{
		"v=0", "c=IN IP4 10.0.0.9", "m=audio 40000 RTP/AVP 8 101",
		"a=rtpmap:8 PCMA/8000", "a=rtpmap:101 telephone-event/8000",
		"a=curr:qos local none", "a=curr:qos remote none",
		"a=des:qos mandatory local sendrecv", "a=des:qos optional remote sendrecv", "",
	}, "\r\n")
	if err := media.configureRemote([]byte(offer)); err != nil {
		t.Fatal(err)
	}
	answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	for _, want := range []string{
		"a=curr:qos local sendrecv", "a=curr:qos remote none",
		"a=des:qos mandatory remote sendrecv", "a=des:qos optional local sendrecv",
	} {
		if !strings.Contains(answer, want+"\r\n") {
			t.Fatalf("answer lacks %q:\n%s", want, answer)
		}
	}

	plain := "v=0\r\nc=IN IP4 10.0.0.9\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
	if err := media.configureRemote([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1))); strings.Contains(answer, "qos") {
		t.Fatalf("answer to an offer without preconditions carries qos:\n%s", answer)
	}
}
