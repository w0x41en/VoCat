package ims

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRTPMediaCarriesPCMOverPCMA(t *testing.T) {
	left, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	if err := left.configureRemote(right.offerSDP(net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatal(err)
	}
	if err := right.configureRemote(left.answerSDP(net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatal(err)
	}
	want := make([]int16, rtpPacketSamples)
	for index := range want {
		want[index] = int16(9000 * math.Sin(float64(index)*2*math.Pi/40))
	}
	if err := left.WritePCM(want); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := right.ReadPCM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("received %d samples, want %d", len(got), len(want))
	}
	for index := range got {
		if difference := math.Abs(float64(got[index]) - float64(want[index])); difference > 700 {
			t.Fatalf("sample %d difference %.0f exceeds G.711 tolerance", index, difference)
		}
	}
}

func TestParseAudioSDPRejectsMissingEndpoint(t *testing.T) {
	if _, _, _, _, err := parseAudioSDP([]byte("v=0\r\nm=audio 0 RTP/AVP 8\r\n")); err == nil {
		t.Fatal("expected unusable SDP error")
	}
}

func TestRTPMediaAdvertisesAndNegotiatesTelephoneEventsAndRTCP(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()

	offer := string(media.offerSDP(net.IPv4(127, 0, 0, 1)))
	for _, required := range []string{
		"RTP/AVP 8 0 97 98 101",
		"a=rtpmap:101 telephone-event/8000",
		"a=fmtp:101 0-15",
		"a=rtcp:",
	} {
		if !strings.Contains(offer, required) {
			t.Fatalf("SDP offer omitted %q:\n%s", required, offer)
		}
	}

	remote := []byte(strings.Join([]string{
		"v=0",
		"c=IN IP4 127.0.0.1",
		"m=audio 41000 RTP/AVP 8 110",
		"a=rtpmap:8 PCMA/8000",
		"a=rtpmap:110 telephone-event/8000",
		"a=fmtp:110 0-15",
		"a=rtcp:41001 IN IP4 127.0.0.1",
		"",
	}, "\r\n"))
	if err := media.configureRemote(remote); err != nil {
		t.Fatal(err)
	}
	answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	if !strings.Contains(answer, "RTP/AVP 8 110") ||
		!strings.Contains(answer, "a=rtpmap:110 telephone-event/8000") {
		t.Fatalf("SDP answer did not preserve negotiated telephone-event payload:\n%s", answer)
	}
	media.mu.RLock()
	rtcpRemote := media.rtcpRemote
	media.mu.RUnlock()
	if rtcpRemote == nil || rtcpRemote.Port != 41001 || !rtcpRemote.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("RTCP endpoint = %v, want 127.0.0.1:41001", rtcpRemote)
	}
}

func TestRTPMediaUsesStableSDPOriginAndNegotiatesHoldDirection(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()

	firstOffer := string(media.offerSDP(net.IPv4(127, 0, 0, 1)))
	secondOffer := string(media.offerSDP(net.IPv4(127, 0, 0, 1)))
	if firstOffer != secondOffer {
		t.Fatalf("unchanged SDP offer changed origin/version:\nfirst=%s\nsecond=%s", firstOffer, secondOffer)
	}
	remote := []byte(strings.Join([]string{
		"v=0", "o=- 9 3 IN IP4 127.0.0.1", "c=IN IP4 127.0.0.1", "a=sendonly",
		"m=audio 41100 RTP/AVP 8", "a=rtpmap:8 PCMA/8000", "",
	}, "\r\n"))
	if err := media.configureRemote(remote); err != nil {
		t.Fatal(err)
	}
	firstAnswer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	secondAnswer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	if firstAnswer != secondAnswer {
		t.Fatalf("unchanged SDP answer changed origin/version:\nfirst=%s\nsecond=%s", firstAnswer, secondAnswer)
	}
	if !strings.Contains(firstAnswer, "a=recvonly") {
		t.Fatalf("sendonly offer was not answered recvonly:\n%s", firstAnswer)
	}
	if err := media.WritePCM(make([]int16, rtpPacketSamples)); err == nil || !strings.Contains(err.Error(), "hold") {
		t.Fatalf("WritePCM while remotely held error = %v", err)
	}
}

func TestParseAudioDescriptionKeepsSelectedAudioMediaScoped(t *testing.T) {
	description, err := parseAudioDescription([]byte(strings.Join([]string{
		"v=0", "c=IN IP4 192.0.2.1", "a=recvonly",
		"m=audio 0 RTP/AVP 8", "a=rtpmap:8 PCMA/8000",
		"m=audio 41200 RTP/AVP 0", "c=IN IP4 192.0.2.2", "a=rtpmap:0 PCMU/8000", "a=sendonly",
		"m=video 41300 RTP/AVP 96", "c=IN IP4 203.0.113.9", "a=inactive", "",
	}, "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if description.port != 41200 || !description.address.Equal(net.ParseIP("192.0.2.2")) ||
		description.direction != "sendonly" || len(description.formats) != 1 || description.formats[0] != "0" {
		t.Fatalf("selected audio description = %#v", description)
	}
}

func TestRTPMediaPacesBufferedPCM(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	port := sink.LocalAddr().(*net.UDPAddr).Port
	remote := []byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")
	if err := media.configureRemote(remote); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := media.WritePCM(make([]int16, 3*rtpPacketSamples)); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 30*time.Millisecond {
		t.Fatalf("three PCM packets were emitted as a burst in %v", elapsed)
	}
}

func TestRTPMediaConstrainsDTMFToNegotiatedFmtp(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	remote := []byte(strings.Join([]string{
		"v=0", "c=IN IP4 127.0.0.1", "m=audio 41400 RTP/AVP 8 110",
		"a=rtpmap:8 PCMA/8000", "a=rtpmap:110 telephone-event/8000", "a=fmtp:110 5,10-11,16-20", "",
	}, "\r\n"))
	if err := media.configureRemote(remote); err != nil {
		t.Fatal(err)
	}
	answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	if !strings.Contains(answer, "a=fmtp:110 5,10-11") {
		t.Fatalf("answer did not intersect implemented telephone events:\n%s", answer)
	}
	if err := media.SendDTMF('6', 40*time.Millisecond); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("unnegotiated DTMF event error = %v", err)
	}
}

func TestRTPMediaCarriesRFC4733DTMF(t *testing.T) {
	left, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	if err := left.configureRemote(right.offerSDP(net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatal(err)
	}
	if err := right.configureRemote(left.answerSDP(net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := left.SendDTMF('5', 120*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	digit, err := right.ReadDTMF(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if digit != '5' {
		t.Fatalf("received DTMF %q, want 5", digit)
	}
	if elapsed := time.Since(started); elapsed < 100*time.Millisecond {
		t.Fatalf("DTMF was emitted as an instantaneous burst in %v", elapsed)
	}
}

func TestRTPMediaRejectsAMRItCannotCode(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	for _, remote := range []string{
		"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 97\r\na=rtpmap:97 AMR-WB/16000\r\na=fmtp:97 robust-sorting=1\r\n",
		"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 96\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1;crc=1\r\n",
		"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 96\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1;interleaving=4\r\n",
	} {
		if err := media.configureRemote([]byte(remote)); err == nil || !strings.Contains(err.Error(), "AMR") {
			t.Fatalf("configureRemote(%q) error = %v, want an unsupported-AMR error", remote, err)
		}
	}
}

func TestRTPMediaPrefersG711AndFallsBackToAMR(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	both := "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 96 8\r\na=rtpmap:96 AMR/8000\r\na=rtpmap:8 PCMA/8000\r\n"
	if err := media.configureRemote([]byte(both)); err != nil || media.Codec() != "PCMA" || media.amr != nil {
		t.Fatalf("AMR+PCMA offer: codec=%q amr=%v err=%v, want PCMA", media.Codec(), media.amr != nil, err)
	}
	// The shape of an IMS answer that refuses G.711: AMR only, octet-aligned,
	// restricted mode set.
	amrOnly := "v=0\r\nc=IN IP6 2001:db8::5\r\nm=audio 41000 RTP/AVP 98 101\r\n" +
		"a=rtpmap:98 AMR/8000\r\na=fmtp:98 octet-align=1;mode-set=0,2,4,7\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
	if err := media.configureRemote([]byte(amrOnly)); err != nil {
		t.Fatal(err)
	}
	if media.Codec() != "AMR" || media.payloadType != 98 || media.amr == nil || !media.amr.parameters.octetAligned {
		t.Fatalf("AMR answer: codec=%q pt=%d amr=%+v", media.Codec(), media.payloadType, media.amr)
	}
	answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	for _, want := range []string{"RTP/AVP 98 101", "a=rtpmap:98 AMR/8000", "a=fmtp:98 octet-align=1;mode-set=0,2,4,7"} {
		if !strings.Contains(answer, want) {
			t.Fatalf("answer lacks %q:\n%s", want, answer)
		}
	}
}

func TestRTPMediaCarriesPCMOverAMR(t *testing.T) {
	for _, octetAligned := range []bool{false, true} {
		left, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		right, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		fmtp, payload := "", amrBandwidthEfficientPayload
		if octetAligned {
			fmtp, payload = "a=fmtp:98 octet-align=1\r\n", amrOctetAlignedPayload
		}
		describe := func(media *rtpMedia) []byte {
			port := media.conn.LocalAddr().(*net.UDPAddr).Port
			return []byte(fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio %d RTP/AVP %d\r\na=rtpmap:%d AMR/8000\r\n%s", port, payload, payload, fmtp))
		}
		if err := left.configureRemote(describe(right)); err != nil {
			t.Fatal(err)
		}
		if err := right.configureRemote(describe(left)); err != nil {
			t.Fatal(err)
		}
		// A speech-like tone: the codec is lossy, so compare energy, not samples.
		var sent float64
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var received float64
		for frame := 0; frame < 10; frame++ {
			samples := make([]int16, rtpPacketSamples)
			for index := range samples {
				value := 6000 * math.Sin(float64(frame*rtpPacketSamples+index)*2*math.Pi*440/8000)
				samples[index] = int16(value)
				sent += value * value
			}
			if err := left.WritePCM(samples); err != nil {
				t.Fatal(err)
			}
			got, err := right.ReadPCM(ctx)
			if err != nil {
				t.Fatalf("octet-aligned=%v frame %d: %v", octetAligned, frame, err)
			}
			if len(got) != rtpPacketSamples {
				t.Fatalf("octet-aligned=%v: decoded %d samples, want %d", octetAligned, len(got), rtpPacketSamples)
			}
			for _, sample := range got {
				received += float64(sample) * float64(sample)
			}
		}
		cancel()
		if ratio := received / sent; ratio < 0.25 || ratio > 4 {
			t.Fatalf("octet-aligned=%v: decoded energy ratio %.2f, want a recognisable tone", octetAligned, ratio)
		}
		left.Close()
		right.Close()
	}
}

func TestAMRCodecFollowsPeerModeRequest(t *testing.T) {
	parameters, ok := parseAMRParameters("octet-align=1;mode-set=2,7", false)
	if !ok {
		t.Fatal("mode-set rejected")
	}
	codec, err := newAMRCodec(parameters)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := codec.encode(make([]int16, rtpPacketSamples))
	if err != nil {
		t.Fatal(err)
	}
	if mode := encoded[1] >> 3 & 0x0f; mode != 7 {
		t.Fatalf("initial frame type = %d, want highest allowed mode 7", mode)
	}
	// CMR=2 (allowed) then CMR=5 (outside the mode set, ignored).
	for _, cmr := range []byte{2, 5} {
		payload := append([]byte{cmr << 4}, encoded[1:]...)
		if _, err := codec.decode(payload); err != nil {
			t.Fatal(err)
		}
	}
	encoded, err = codec.encode(make([]int16, rtpPacketSamples))
	if err != nil {
		t.Fatal(err)
	}
	if mode := encoded[1] >> 3 & 0x0f; mode != 2 {
		t.Fatalf("frame type after CMR = %d, want 2", mode)
	}
}

func TestValidateRTCPCompoundPacket(t *testing.T) {
	valid := buildRTCPReceiverReport(0x01020304, "receiver@example.test")
	if err := validateRTCPCompound(valid); err != nil {
		t.Fatalf("valid compound receiver report rejected: %v", err)
	}
	if err := validateRTCPCompound([]byte{0x80, 201, 0, 2, 1, 2, 3, 4}); err == nil {
		t.Fatal("truncated RTCP packet was accepted")
	}
	if err := validateRTCPCompound([]byte{0x80, 201, 0, 1, 1, 2, 3, 4}); err == nil {
		t.Fatal("bare receiver report without SDES CNAME was accepted")
	}
}

func TestRTCPReportIsCompoundWithCNAME(t *testing.T) {
	packet := buildRTCPReceiverReport(0x01020304, "vocat-test@example.test")
	if err := validateRTCPCompound(packet); err != nil {
		t.Fatalf("generated compound RTCP rejected: %v", err)
	}
	if len(packet) < 16 || packet[1] != 201 {
		t.Fatalf("compound RTCP does not start with RR: %x", packet)
	}
	firstLength := (int(binary.BigEndian.Uint16(packet[2:4])) + 1) * 4
	if firstLength >= len(packet) || packet[firstLength+1] != 202 || !strings.Contains(string(packet[firstLength:]), "vocat-test@example.test") {
		t.Fatalf("compound RTCP omitted SDES CNAME: %x", packet)
	}
}

func TestMalformedPacketsCannotRewriteSymmetricMediaPorts(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	source, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	rtcpSource, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rtcpSource.Close()
	remoteSDP := []byte(strings.Join([]string{
		"v=0", "c=IN IP4 127.0.0.1", "m=audio 41000 RTP/AVP 8",
		"a=rtpmap:8 PCMA/8000", "a=rtcp:41001 IN IP4 127.0.0.1", "",
	}, "\r\n"))
	if err := media.configureRemote(remoteSDP); err != nil {
		t.Fatal(err)
	}
	_, _ = source.WriteToUDP([]byte{0x80, 8}, media.conn.LocalAddr().(*net.UDPAddr))
	_, _ = rtcpSource.WriteToUDP([]byte{0x80, 201, 0, 2}, media.rtcpConn.LocalAddr().(*net.UDPAddr))
	time.Sleep(20 * time.Millisecond)
	media.mu.RLock()
	rtpPort, rtcpPort := media.remote.Port, media.rtcpRemote.Port
	media.mu.RUnlock()
	if rtpPort != 41000 || rtcpPort != 41001 {
		t.Fatalf("malformed packets rewrote negotiated ports to RTP=%d RTCP=%d", rtpPort, rtcpPort)
	}

	validRTP := make([]byte, 13)
	validRTP[0], validRTP[1] = 0x80, 8
	_, _ = source.WriteToUDP(validRTP, media.conn.LocalAddr().(*net.UDPAddr))
	validRTCP := buildRTCPReceiverReport(0x01020304, "symmetric@example.test")
	_, _ = rtcpSource.WriteToUDP(validRTCP, media.rtcpConn.LocalAddr().(*net.UDPAddr))
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		media.mu.RLock()
		rtpPort, rtcpPort = media.remote.Port, media.rtcpRemote.Port
		media.mu.RUnlock()
		if rtpPort == source.LocalAddr().(*net.UDPAddr).Port && rtcpPort == rtcpSource.LocalAddr().(*net.UDPAddr).Port {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("valid packets did not update symmetric ports: RTP=%d RTCP=%d", rtpPort, rtcpPort)
}

func TestRTPMediaFallsBackToAMRWBOnlyWhenNothingElseIsOffered(t *testing.T) {
	media, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer media.Close()
	both := "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 104 96\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\na=rtpmap:96 AMR/8000\r\n"
	if err := media.configureRemote([]byte(both)); err != nil || media.Codec() != "AMR" {
		t.Fatalf("AMR-WB+AMR offer: codec=%q err=%v, want AMR-NB", media.Codec(), err)
	}
	wbOnly := "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 104 100 101\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-set=0,1,2\r\n" +
		"a=rtpmap:100 telephone-event/16000\r\na=fmtp:100 0-15\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
	if err := media.configureRemote([]byte(wbOnly)); err != nil {
		t.Fatal(err)
	}
	if media.Codec() != "AMR-WB" || media.amr == nil || !media.amr.parameters.wideband || media.telephoneEventPayload != 100 {
		t.Fatalf("AMR-WB offer: codec=%q telephone-event=%d", media.Codec(), media.telephoneEventPayload)
	}
	answer := string(media.answerSDP(net.IPv4(127, 0, 0, 1)))
	for _, want := range []string{"RTP/AVP 104 100", "a=rtpmap:104 AMR-WB/16000", "a=fmtp:104 mode-set=0,1,2", "a=rtpmap:100 telephone-event/16000"} {
		if !strings.Contains(answer, want) {
			t.Fatalf("answer lacks %q:\n%s", want, answer)
		}
	}
}

func TestRTPMediaCarriesPCMOverAMRWB(t *testing.T) {
	left, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	describe := func(media *rtpMedia) []byte {
		port := media.conn.LocalAddr().(*net.UDPAddr).Port
		return []byte(fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio %d RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\n", port))
	}
	if err := left.configureRemote(describe(right)); err != nil {
		t.Fatal(err)
	}
	if err := right.configureRemote(describe(left)); err != nil {
		t.Fatal(err)
	}
	startTimestamp := left.timestamp
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var sent, received float64
	for frame := 0; frame < 15; frame++ {
		samples := make([]int16, rtpPacketSamples)
		for index := range samples {
			value := 6000 * math.Sin(float64(frame*rtpPacketSamples+index)*2*math.Pi*440/8000)
			samples[index] = int16(value)
			if frame >= 5 {
				sent += value * value
			}
		}
		if err := left.WritePCM(samples); err != nil {
			t.Fatal(err)
		}
		got, err := right.ReadPCM(ctx)
		if err != nil {
			t.Fatalf("frame %d: %v", frame, err)
		}
		if len(got) != rtpPacketSamples {
			t.Fatalf("decoded %d samples at 8 kHz, want %d", len(got), rtpPacketSamples)
		}
		if frame >= 5 { // skip the codec and filter start-up
			for _, sample := range got {
				received += float64(sample) * float64(sample)
			}
		}
	}
	if ratio := received / sent; ratio < 0.1 || ratio > 4 {
		t.Fatalf("decoded energy ratio %.2f, want a recognisable tone", ratio)
	}
	if ticks := left.timestamp - startTimestamp; ticks != 15*320 {
		t.Fatalf("RTP timestamp advanced %d, want 16 kHz ticks (4800)", ticks)
	}
}

func TestHalfBandResamplerRoundTripKeepsATone(t *testing.T) {
	var up, down halfBandResampler
	var sent, received float64
	for frame := 0; frame < 20; frame++ {
		samples := make([]int16, rtpPacketSamples)
		for index := range samples {
			samples[index] = int16(8000 * math.Sin(float64(frame*rtpPacketSamples+index)*2*math.Pi*1000/8000))
		}
		wide := up.up(samples)
		if len(wide) != 2*rtpPacketSamples {
			t.Fatalf("up produced %d samples", len(wide))
		}
		narrow := down.down(wide)
		if len(narrow) != rtpPacketSamples {
			t.Fatalf("down produced %d samples", len(narrow))
		}
		if frame >= 2 {
			for index := range samples {
				sent += float64(samples[index]) * float64(samples[index])
				received += float64(narrow[index]) * float64(narrow[index])
			}
		}
	}
	if ratio := received / sent; ratio < 0.9 || ratio > 1.1 {
		t.Fatalf("1 kHz tone energy ratio through 8-16-8 kHz = %.3f, want about 1", ratio)
	}
}

func TestAMRWBLimiterKeepsEncoderInputBelowItsSafeLevel(t *testing.T) {
	codec, err := newAMRCodec(amrParameters{wideband: true})
	if err != nil {
		t.Fatal(err)
	}
	loud := make([]int16, 2*rtpPacketSamples)
	for index := range loud {
		loud[index] = int16(32000 * math.Sin(float64(index)*2*math.Pi*500/16000))
	}
	codec.limit(loud)
	for _, sample := range loud {
		if sample > amrWidebandPeak || sample < -amrWidebandPeak {
			t.Fatalf("limited sample %d exceeds %d", sample, amrWidebandPeak)
		}
	}
	quiet := []int16{1000, -1000}
	for range 200 {
		codec.limit(quiet)
		quiet[0], quiet[1] = 1000, -1000
	}
	if codec.limiter < 0.99 {
		t.Fatalf("limiter gain %.2f did not recover for quiet speech", codec.limiter)
	}
}

func TestFinalAnswerKeepsEarlyMediaWhen2xxHasNoSDP(t *testing.T) {
	caller, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	callee, err := newRTPMedia(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer callee.Close()

	if err := caller.configureFinalAnswer(nil); err == nil {
		t.Fatal("bodiless 2xx without an early answer must fail")
	}
	// 183 Session Progress carries the answer.
	if err := caller.configureRemote(callee.answerSDP(net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatal(err)
	}
	if err := caller.configureFinalAnswer(nil); err != nil {
		t.Fatalf("bodiless 2xx after early answer: %v", err)
	}
	if err := caller.configureFinalAnswer([]byte("\r\n")); err != nil {
		t.Fatalf("blank 2xx body after early answer: %v", err)
	}
	if !caller.ready() {
		t.Fatal("media lost its early answer")
	}
}
