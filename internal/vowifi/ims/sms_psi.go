package ims

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"vocat/internal/vowifi"
)

// smsCenterPSIReader is optional: older AKA adapters retain numeric SMSC routing.
// The PSI selects only the SIP target, never the RP-Destination address.
type smsCenterPSIReader interface {
	ReadSMSCenterPSI(context.Context, string) (string, error)
}

// smsTarget returns the Request-URI for an MS-originated RP message: the SM-SC
// PSI the card provisions in EF_PSISMSC (TS 24.341 5.3.1.2), else a tel URI
// built from the numeric service centre. The card value is read once per
// session; a failed or invalid read falls back without retrying every SMS.
// Ported from dev-legacy bac5cb1/e08fca5/6fc9a4b.
func (session *Session) smsTarget(ctx context.Context, smsc string) (string, error) {
	fallback := "tel:" + normalizeE164(smsc)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	reader, ok := session.provider.aka.(smsCenterPSIReader)
	if !ok {
		return fallback, nil
	}
	session.smsPSIMu.Lock()
	defer session.smsPSIMu.Unlock()
	if !session.smsPSIRead {
		psi, err := reader.ReadSMSCenterPSI(ctx, session.request.DeviceID)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", err
		}
		session.smsPSIRead = true
		session.smsPSINotProvisioned = errors.Is(err, vowifi.ErrSMSCenterPSINotProvisioned)
		valid := err == nil && validSMSPSI(psi)
		session.smsPSIError = err
		if err == nil && !valid {
			session.smsPSIError = errors.New("ims: EF_PSISMSC is empty or contains an invalid URI")
		}
		session.smsPSI = ""
		if valid {
			session.smsPSI = psi
		}
		if logger := session.imsLogger(); logger != nil {
			attrs := []any{
				"category", "vowifi", "event", "ims_sms_psi",
				"device_id", session.request.DeviceID,
				"psi_present", valid,
			}
			if valid {
				attrs = append(attrs, "psi_form", sipURIForm(psi))
			} else if session.smsPSINotProvisioned {
				attrs = append(attrs, "psi_status", "not_provisioned", "reason", "sim_service_not_available")
			} else if session.smsPSIError != nil {
				// The read error may quote card data; log only that it failed.
				attrs = append(attrs, "psi_status", "unavailable")
			}
			logger.Info("IMS SMS service centre PSI resolved", attrs...)
		}
	}
	if session.smsPSI != "" {
		return session.smsPSI, nil
	}
	return fallback, nil
}

// smsMemoryTarget returns the RP-SMMA Request-URI and where it came from. It
// follows RP-DATA: the card's PSI when usable, else the numeric service centre
// as a tel URI. TS 24.341 names no numeric route for RP-SMMA, but Vodafone UK
// (234-15) RP-ACKs it (2026-10-08) and its cards provision no EF_PSISMSC; a
// network that refuses it only costs one rejected MESSAGE per registration.
func (session *Session) smsMemoryTarget(ctx context.Context, smsc string) (string, string, error) {
	target, err := session.smsTarget(ctx, smsc)
	if err != nil {
		return "", "", err
	}
	session.smsPSIMu.Lock()
	defer session.smsPSIMu.Unlock()
	if session.smsPSI != "" && target == session.smsPSI {
		return target, "sim_psi", nil
	}
	return target, "service_centre_number", nil
}

// rejectSMSPSI stops routing by the card PSI after the network refused a
// MESSAGE addressed to it; later submissions use the numeric tel URI.
func (session *Session) rejectSMSPSI(response *sipResponse) {
	session.smsPSIMu.Lock()
	session.smsPSI = ""
	session.smsPSIError = errors.New("ims: network rejected the EF_PSISMSC route")
	session.smsPSIMu.Unlock()
	if logger := session.imsLogger(); logger != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		logger.Warn("IMS SMS service centre PSI rejected; falling back to tel URI",
			"category", "vowifi", "event", "ims_sms_psi_rejected",
			"device_id", session.request.DeviceID, "sip_status", status)
	}
}

// validSMSPSI accepts a conservative bare SIP/SIPS/TEL routing URI. Unlike the
// header URI helpers it never extracts a URI from display names or trims input.
// URI headers, passwords and nested escapes are intentionally not supported:
// a SIM service-centre route must not supply MESSAGE headers or credentials.
// Validate decoded bytes too, but preserve the original URI on the wire.
func validSMSPSI(uri string) bool {
	decoded, err := url.PathUnescape(uri)
	if err != nil {
		return false
	}
	for _, value := range []string{uri, decoded} {
		for _, c := range value {
			if c <= 32 || c >= 127 || strings.ContainsRune("<>\"\\?#", c) {
				return false
			}
		}
	}
	if strings.Contains(decoded, "%") {
		return false
	}
	scheme, rest, ok := strings.Cut(uri, ":")
	if !ok || rest == "" {
		return false
	}
	switch strings.ToLower(scheme) {
	case "sip", "sips":
		if user, host, found := strings.Cut(rest, "@"); found {
			if !smsPSIComponent(user, "&=+$,;/") {
				return false
			}
			rest = host
		}
		address, params, hasParams := strings.Cut(rest, ";")
		if hasParams && !smsPSIParameters(params) {
			return false
		}
		host := address
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			host = address[1 : len(address)-1]
		} else if strings.Contains(address, ":") {
			var port string
			host, port, err = net.SplitHostPort(address)
			if err != nil || !smsPSIChars(port, "0123456789") {
				return false
			}
			if _, err := decimalPort(port); err != nil {
				return false
			}
		}
		if strings.ContainsAny(address, "[]") {
			return strings.Contains(host, ":") && net.ParseIP(host) != nil
		}
		return smsPSIHost(host)
	case "tel":
		number, params, hasParams := strings.Cut(rest, ";")
		if hasParams && !smsPSIParameters(params) {
			return false
		}
		global := strings.HasPrefix(number, "+")
		number = strings.TrimPrefix(number, "+")
		if !smsPSIChars(number, "0123456789-.()") || !strings.ContainsAny(number, "0123456789") {
			return false
		}
		if !global {
			for _, param := range strings.Split(params, ";") {
				key, value, found := strings.Cut(param, "=")
				if found && strings.EqualFold(key, "phone-context") {
					return smsPSIHost(value) || (strings.HasPrefix(value, "+") && smsPSIChars(value[1:], "0123456789-.()") && strings.ContainsAny(value, "0123456789"))
				}
			}
			return false
		}
		return true
	default:
		return false
	}
}

func smsPSIParameters(params string) bool {
	for _, param := range strings.Split(params, ";") {
		key, value, hasValue := strings.Cut(param, "=")
		if !smsPSIComponent(key, "[]/:&+$") || (hasValue && !smsPSIComponent(value, "[]/:&+$")) {
			return false
		}
	}
	return true
}

func smsPSIComponent(value, extra string) bool {
	decoded, err := url.PathUnescape(value)
	return err == nil && smsPSIChars(decoded, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.!~*'()"+extra)
}

func smsPSIChars(value, allowed string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune(allowed, c) {
			return false
		}
	}
	return true
}

func smsPSIHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	// RFC 3261 hostname toplabel starts with ALPHA; malformed IPv4 must not
	// sneak through as a numeric DNS name after ParseIP rejects it.
	top := labels[len(labels)-1]
	if top == "" || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(top[0])) {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || !smsPSIChars(label, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") {
			return false
		}
	}
	return true
}
