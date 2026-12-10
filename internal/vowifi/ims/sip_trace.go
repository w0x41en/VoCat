package ims

import (
	"os"
	"sort"
	"strings"
)

// sipTraceEnabled turns on full header dumps of call signalling (INVITE and
// its dialog: ACK, CANCEL, BYE, PRACK, UPDATE, plus REGISTER) for field
// debugging. It is off
// unless VOCAT_SIP_TRACE=1 is set in the service environment, because the
// dump carries phone numbers and addresses that normal logs only hash.
func sipTraceEnabled() bool {
	return strings.TrimSpace(os.Getenv("VOCAT_SIP_TRACE")) == "1"
}

func sipTraceMethod(cseq string) bool {
	fields := strings.Fields(cseq)
	if len(fields) < 2 {
		return false
	}
	switch strings.ToUpper(fields[1]) {
	case "INVITE", "ACK", "CANCEL", "BYE", "PRACK", "UPDATE", "REGISTER":
		return true
	}
	return false
}

// sipTraceDump renders a parsed message's headers, one per line and sorted by
// name (the parser does not keep wire order), plus its body. Credentials are
// never printed.
func sipTraceDump(startLine string, headers map[string][]string, body []byte) string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var builder strings.Builder
	builder.WriteString(startLine)
	builder.WriteString("\n")
	for _, name := range names {
		lower := strings.ToLower(name)
		for _, value := range headers[name] {
			if lower == "authorization" || lower == "proxy-authorization" ||
				lower == "www-authenticate" || lower == "proxy-authenticate" {
				value = "<redacted>"
			}
			builder.WriteString(name)
			builder.WriteString(": ")
			builder.WriteString(value)
			builder.WriteString("\n")
		}
	}
	if len(body) > 0 {
		builder.WriteString("\n")
		builder.Write(body)
	}
	dump := builder.String()
	if len(dump) > 8192 {
		dump = dump[:8192] + "..."
	}
	return dump
}
