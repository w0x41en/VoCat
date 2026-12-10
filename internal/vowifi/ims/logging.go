package ims

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// sipLogHash keeps SIP identifiers and telephone numbers out of logs while
// still allowing one transaction to be followed across multiple events.
func sipLogHash(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

func (session *Session) logSIPRequest(event, direction string, request *sipRequest, extra ...any) {
	logger := session.imsLogger()
	if logger == nil || request == nil {
		return
	}
	attrs := []any{
		"category", "vowifi",
		"event", event,
		"device_id", session.request.DeviceID,
		"direction", direction,
		"transport", session.transport,
		"method", request.Method,
		"call_id_sha256", sipLogHash(request.value("Call-ID")),
		"cseq", request.value("CSeq"),
		"from_sha256", sipLogHash(request.value("From")),
		"to_sha256", sipLogHash(request.value("To")),
		"request_uri_sha256", sipLogHash(request.URI),
		"content_length", len(request.Body),
		"has_sdp", strings.EqualFold(strings.TrimSpace(strings.SplitN(request.value("Content-Type"), ";", 2)[0]), "application/sdp"),
	}
	if request.Method == "INVITE" || request.Method == "MESSAGE" {
		attrs = append(attrs, "request_uri_form", sipURIForm(request.URI))
	}
	if request.Method == "INVITE" || request.Method == "REGISTER" {
		attrs = append(attrs, "has_pani", strings.TrimSpace(request.value("P-Access-Network-Info")) != "")
	}
	attrs = append(attrs, sipMessageDiagnostics(request.values, request.Body, false)...)
	attrs = append(attrs, extra...)
	logger.Info("IMS SIP request", attrs...)
	if sipTraceEnabled() && sipTraceMethod(request.value("CSeq")) {
		logger.Info("IMS SIP trace", "category", "vowifi", "event", "ims_sip_trace", "direction", direction,
			"message", sipTraceDump(request.Method+" "+request.URI+" SIP/2.0", request.Headers, request.Body))
	}
}

func (session *Session) logSIPResponse(event, direction string, response *sipResponse, extra ...any) {
	logger := session.imsLogger()
	if logger == nil || response == nil {
		return
	}
	attrs := []any{
		"category", "vowifi",
		"event", event,
		"device_id", session.request.DeviceID,
		"direction", direction,
		"transport", session.transport,
		"status", response.StatusCode,
		"reason", safeSIPDiagnostic(response.Reason),
		"call_id_sha256", sipLogHash(response.value("Call-ID")),
		"cseq", response.value("CSeq"),
		"from_sha256", sipLogHash(response.value("From")),
		"to_sha256", sipLogHash(response.value("To")),
		"content_length", len(response.Body),
		"has_sdp", strings.EqualFold(strings.TrimSpace(strings.SplitN(response.value("Content-Type"), ";", 2)[0]), "application/sdp"),
	}
	attrs = append(attrs, sipMessageDiagnostics(response.values, response.Body, response.StatusCode >= 300)...)
	attrs = append(attrs, extra...)
	logger.Info("IMS SIP response", attrs...)
	if sipTraceEnabled() && sipTraceMethod(response.value("CSeq")) {
		logger.Info("IMS SIP trace", "category", "vowifi", "event", "ims_sip_trace", "direction", direction,
			"message", sipTraceDump(fmt.Sprintf("SIP/2.0 %d %s", response.StatusCode, response.Reason), response.Headers, response.Body))
	}
}

func (session *Session) logSIPError(event string, err error, extra ...any) {
	logger := session.imsLogger()
	if logger == nil {
		return
	}
	attrs := []any{
		"category", "vowifi",
		"event", event,
		"device_id", session.request.DeviceID,
		"transport", session.transport,
	}
	if err != nil {
		attrs = append(attrs, "error", safeSIPDiagnostic(err.Error()))
	}
	attrs = append(attrs, extra...)
	logger.Warn("IMS SIP runtime diagnostic", attrs...)
}

func (session *Session) logSIPBytes(event, direction string, packet []byte, extra ...any) {
	parsed, err := parseSIPPacket(packet)
	if err != nil {
		return
	}
	if parsed.Request != nil {
		session.logSIPRequest(event, direction, parsed.Request, extra...)
	}
	if parsed.Response != nil {
		session.logSIPResponse(event, direction, parsed.Response, extra...)
	}
}

func (session *Session) logCall(event string, call *imsCall, extra ...any) {
	logger := session.imsLogger()
	if logger == nil || call == nil {
		return
	}
	session.callMu.Lock()
	public := call.public
	session.callMu.Unlock()
	attrs := []any{
		"category", "vowifi",
		"event", event,
		"device_id", session.request.DeviceID,
		"call_id_sha256", sipLogHash(call.callID),
		"direction", public.Direction,
		"state", public.State,
		"number_sha256", sipLogHash(public.Number),
		"sip_code", public.SIPCode,
		"media_ready", public.MediaReady,
	}
	attrs = append(attrs, extra...)
	logger.Info("IMS call diagnostic", attrs...)
}

func (session *Session) logCallByID(event, id string, extra ...any) {
	if session == nil {
		return
	}
	session.callMu.Lock()
	call := session.calls[id]
	session.callMu.Unlock()
	if call != nil {
		session.logCall(event, call, extra...)
	}
}

func sipContentLength(request *sipRequest) int {
	if request == nil {
		return 0
	}
	value := strings.TrimSpace(request.value("Content-Length"))
	length, err := strconv.Atoi(value)
	if err != nil || length < 0 {
		return len(request.Body)
	}
	return length
}

// sipMessageDiagnostics returns what explains a call or message failure without
// identifying anyone: the service and extension headers, a rejection's own
// explanation, and the shape of any SDP (never its addresses).
func sipMessageDiagnostics(values func(string) []string, body []byte, rejected bool) []any {
	var attrs []any
	header := func(key, name string) {
		if value := strings.Join(values(name), ", "); strings.TrimSpace(value) != "" {
			attrs = append(attrs, key, safeSIPDiagnostic(value))
		}
	}
	header("require", "Require")
	header("supported", "Supported")
	header("accept_contact", "Accept-Contact")
	header("p_preferred_service", "P-Preferred-Service")
	header("p_asserted_service", "P-Asserted-Service")
	header("session_expires", "Session-Expires")
	header("min_se", "Min-SE")
	if rejected {
		header("warning", "Warning")
		header("reason_header", "Reason")
		header("unsupported", "Unsupported")
		header("retry_after", "Retry-After")
		header("server", "Server")
	}
	contentType := strings.Join(values("Content-Type"), "")
	if strings.EqualFold(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]), "application/sdp") && len(body) > 0 {
		attrs = append(attrs, sdpDiagnostics(body)...)
	}
	return attrs
}

// sdpDiagnostics summarizes an SDP body for logs: the address family, each
// media line without its port, the codecs on offer, the direction, and
// whether QoS preconditions or bandwidth lines are present.
func sdpDiagnostics(body []byte) []any {
	var families, media, codecs, bandwidth []string
	direction := ""
	preconditions := false
	for _, raw := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "c="):
			if fields := strings.Fields(line[2:]); len(fields) >= 2 && !containsString(families, fields[1]) {
				families = append(families, fields[1])
			}
		case strings.HasPrefix(line, "m="):
			if fields := strings.Fields(line[2:]); len(fields) >= 3 {
				media = append(media, strings.Join(append([]string{fields[0]}, fields[2:]...), " "))
			}
		case strings.HasPrefix(line, "b="):
			bandwidth = append(bandwidth, line[2:])
		case strings.HasPrefix(strings.ToLower(line), "a=rtpmap:"):
			codecs = append(codecs, line[len("a=rtpmap:"):])
		case strings.HasPrefix(line, "a=curr:"), strings.HasPrefix(line, "a=des:"), strings.HasPrefix(line, "a=conf:"):
			preconditions = true
		case isSDPDirection(line):
			direction = strings.TrimPrefix(line, "a=")
		}
	}
	attrs := []any{
		"sdp_family", strings.Join(families, ","),
		"sdp_media", safeSIPDiagnostic(strings.Join(media, "; ")),
		"sdp_codecs", safeSIPDiagnostic(strings.Join(codecs, ", ")),
		"sdp_preconditions", preconditions,
	}
	if direction != "" {
		attrs = append(attrs, "sdp_direction", direction)
	}
	if len(bandwidth) > 0 {
		attrs = append(attrs, "sdp_bandwidth", strings.Join(bandwidth, ","))
	}
	return attrs
}

// sipURIForm describes how a request URI addresses its target, e.g.
// "tel local phone-context=+44" or "sip global", without the number itself.
func sipURIForm(uri string) string {
	uri = strings.Trim(strings.TrimSpace(uri), "<>")
	scheme, rest, found := strings.Cut(uri, ":")
	if !found {
		return "unknown"
	}
	scheme = strings.ToLower(scheme)
	target, params, _ := strings.Cut(rest, ";")
	target, _, _ = strings.Cut(target, "@")
	form := scheme + " local"
	if strings.HasPrefix(target, "+") {
		form = scheme + " global"
	}
	for _, param := range strings.Split(params, ";") {
		name, value, _ := strings.Cut(param, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "phone-context":
			form += " phone-context=" + safeSIPDiagnostic(value)
		case "user":
			form += " user=" + safeSIPDiagnostic(value)
		}
	}
	return form
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// logSecurityOffer records the SPIs and ports a REGISTER offers in its
// Security-Client, in the hex form tcpdump prints for ESP, so a P-CSCF
// sending on an SPI the UE never installed can be traced to the offer it
// came from.
func (session *Session) logSecurityOffer(cseq uint32, expires int, offer securityProposal) {
	logger := session.imsLogger()
	if logger == nil {
		return
	}
	logger.Info("IMS security offer",
		"category", "vowifi",
		"event", "ims_security_offer",
		"device_id", session.request.DeviceID,
		"cseq", cseq,
		"expires", expires,
		"reregistration", session.securityActive,
		"ue_spi_c", ipsecSPIHex(offer.spiClient),
		"ue_spi_s", ipsecSPIHex(offer.spiServer),
		"ue_port_c", offer.portClient,
		"ue_port_s", offer.portServer)
}

// logIPSecInstalled records the SA set just handed to the kernel. Inbound
// traffic arrives on the UE SPIs, outbound leaves on the P-CSCF ones.
func (session *Session) logIPSecInstalled(stage string, config IPSecSAConfig) {
	logger := session.imsLogger()
	if logger == nil {
		return
	}
	logger.Info("IMS IPsec security associations installed",
		"category", "vowifi",
		"event", "ims_ipsec_installed",
		"device_id", session.request.DeviceID,
		"stage", stage,
		"ue_spi_c", ipsecSPIHex(config.UEClientSPI),
		"ue_spi_s", ipsecSPIHex(config.UEServerSPI),
		"pcscf_spi_c", ipsecSPIHex(config.PCSCFClientSPI),
		"pcscf_spi_s", ipsecSPIHex(config.PCSCFServerSPI),
		"ue_port_c", config.UEClientPort,
		"ue_port_s", config.UEServerPort,
		"pcscf_port_c", config.PCSCFClientPort,
		"pcscf_port_s", config.PCSCFServerPort,
		"local_ip", config.LocalIP.String())
}

func ipsecSPIHex(spi uint32) string {
	return fmt.Sprintf("0x%08x", spi)
}
