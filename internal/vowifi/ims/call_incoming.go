package ims

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"strconv"
	"strings"
	"time"
)

// RFC 3261 timers for the UAS side of an incoming INVITE. A reliable
// provisional response (RFC 3262) is retransmitted with a doubling interval
// until PRACK; a 2xx is retransmitted with the interval capped at T2 until
// ACK. Both give up after 64*T1.
const (
	sipTimerT1        = 500 * time.Millisecond
	sipTimerT2        = 4 * time.Second
	sipTransactionMax = 64 * sipTimerT1
)

const incomingCallAllow = "Allow: INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE"

// prackAnswerWait bounds how long an answer waits for the PRACK of a reliable
// provisional response before it gives up on the call.
const prackAnswerWait = 10 * time.Second

func sipHeaderHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(item), token) {
				return true
			}
		}
	}
	return false
}

// incomingDialogHeaders are the headers every dialog-forming response to an
// incoming INVITE carries. Contact is mandatory in 18x/2xx that create a
// dialog (RFC 3261 12.1.1); P-Access-Network-Info follows the carrier profile,
// so networks such as Globe that refuse it still get none.
func (session *Session) incomingDialogHeaders() []string {
	return session.appendPAccessNetworkInfoHeader([]string{session.dialogContactHeader(), incomingCallAllow})
}

// isRetransmittedInvite matches a retransmission of the INVITE that created
// call: same CSeq, same remote tag and still no To tag. Its answer is the last
// response already sent, never a second call.
func isRetransmittedInvite(request *sipRequest, call *imsCall) bool {
	if call == nil || call.inviteCSeq == 0 || call.public.Direction != "incoming" {
		return false
	}
	cseq, method, err := cseqNumber(request.value("CSeq"))
	return err == nil && method == "INVITE" && cseq == call.inviteCSeq &&
		headerParameter(request.value("To"), "tag") == "" &&
		headerParameter(request.value("From"), "tag") == headerParameter(call.to, "tag")
}

// sendIncomingProvisional answers a new INVITE with 180 Ringing. When the
// caller requires 100rel the 180 is reliable: it carries the SDP answer (or,
// for an INVITE without an offer, our offer, answered in the PRACK) and is
// retransmitted until the PRACK arrives (RFC 3262).
func (session *Session) sendIncomingProvisional(call *imsCall, request *sipRequest, respond func([]byte) error) {
	headers := session.incomingDialogHeaders()
	var body []byte
	reliable := sipHeaderHasToken(request.values("Require"), "100rel")
	session.callMu.Lock()
	if reliable {
		call.reliableRSeq = randomRSeq()
		call.prackDone = make(chan struct{})
		headers = append(headers, "Require: 100rel", "RSeq: "+strconv.FormatUint(uint64(call.reliableRSeq), 10))
	}
	session.callMu.Unlock()
	if reliable {
		if len(request.Body) > 0 {
			body = call.media.answerSDP(session.localMediaIP())
		} else {
			body = call.media.offerSDP(session.localMediaIP())
		}
	}
	response, err := buildSIPResponseWithBody(request, 180, session.fromTag, body, headers...)
	if err != nil {
		return
	}
	session.callMu.Lock()
	call.lastResponse = response
	if reliable {
		call.sdpAnswered = len(request.Body) > 0
		call.reliableOffer = len(request.Body) == 0
	}
	session.callMu.Unlock()
	_ = respond(response)
	if !reliable {
		return
	}
	session.retransmitIncoming(call, response, respond, false, func() {
		// RFC 3262 section 3: no PRACK within 64*T1 rejects the INVITE.
		if rejected, err := buildSIPResponseWithBody(request, 500, session.fromTag, nil); err == nil {
			_ = respond(rejected)
		}
		session.finishCall(call.callID, "failed", 500, "reliable provisional response was never acknowledged with PRACK")
	})
}

func randomRSeq() uint32 {
	var seed [4]byte
	if _, err := cryptorand.Read(seed[:]); err == nil {
		if value := binary.BigEndian.Uint32(seed[:]) & 0x7fffffff; value != 0 {
			return value
		}
	}
	return 1
}

// retransmitIncoming resends response until the call's pending PRACK (for a
// reliable provisional) or ACK (for a 2xx) arrives, the call ends, or 64*T1
// elapses, which runs onTimeout. A 2xx is only retransmitted over UDP, where
// the transport does not guarantee delivery; reliable provisionals are
// retransmitted on every transport as RFC 3262 requires.
func (session *Session) retransmitIncoming(call *imsCall, response []byte, respond func([]byte) error, final bool, onTimeout func()) {
	base := session.refreshContext
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	session.callMu.Lock()
	if call.retransmitStop != nil {
		call.retransmitStop()
	}
	call.retransmitStop = cancel
	done := call.prackDone
	if final {
		done = call.ackDone
	}
	session.callMu.Unlock()
	if done == nil {
		cancel()
		return
	}
	resend := !final || strings.EqualFold(session.transport, "udp")
	go func() {
		defer cancel()
		deadline := time.NewTimer(sipTransactionMax)
		defer deadline.Stop()
		interval := sipTimerT1
		tick := time.NewTimer(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-deadline.C:
				if onTimeout != nil {
					onTimeout()
				}
				return
			case <-tick.C:
				if resend {
					_ = respond(response)
				}
				interval *= 2
				if final && interval > sipTimerT2 {
					interval = sipTimerT2
				}
				tick.Reset(interval)
			}
		}
	}()
}

// handleIncomingPRACK acknowledges the reliable provisional response of an
// incoming call (RFC 3262). The RAck must name the outstanding RSeq and the
// INVITE CSeq; a PRACK for our offer carries the caller's answer.
func (session *Session) handleIncomingPRACK(request *sipRequest, respond func([]byte) error) bool {
	callID := strings.TrimSpace(request.value("Call-ID"))
	session.callMu.Lock()
	call := session.calls[callID]
	if call == nil {
		session.callMu.Unlock()
		if response, err := buildSIPResponseWithBody(request, 481, session.fromTag, nil); err == nil {
			_ = respond(response)
		}
		return true
	}
	rack := strings.Fields(request.value("RAck"))
	matches := len(rack) == 3 && call.reliableRSeq != 0 &&
		rack[0] == strconv.FormatUint(uint64(call.reliableRSeq), 10) &&
		rack[1] == strconv.FormatUint(uint64(call.inviteCSeq), 10) && strings.EqualFold(rack[2], "INVITE")
	pending := call.prackDone
	needsAnswer := call.reliableOffer && pending != nil
	session.callMu.Unlock()
	if !matches {
		if response, err := buildSIPResponseWithBody(request, 481, session.fromTag, nil); err == nil {
			_ = respond(response)
		}
		return true
	}
	var answerErr error
	if needsAnswer {
		if len(request.Body) == 0 {
			answerErr = errNoPRACKAnswer
		} else {
			answerErr = call.media.configureRemote(request.Body)
		}
	}
	if response, err := buildSIPResponseWithBody(request, 200, session.fromTag, nil); err == nil {
		_ = respond(response)
	}
	session.callMu.Lock()
	if pending != nil && call.prackDone == pending {
		close(pending)
		call.prackDone = nil
		if answerErr == nil && needsAnswer {
			call.sdpAnswered = true
		}
	}
	invite, inviteRespond := call.invite, call.respond
	session.callMu.Unlock()
	if answerErr != nil {
		if invite != nil && inviteRespond != nil {
			if rejected, err := buildSIPResponseWithBody(invite, 488, session.fromTag, nil); err == nil {
				_ = inviteRespond(rejected)
			}
		}
		session.finishCall(callID, "failed", 488, answerErr.Error())
	}
	return true
}
