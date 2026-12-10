package ike

// Names for IKEv2 error Notify types, ported from dev-legacy 34c2156.

// ikeNotifyName resolves the RFC 7296 error types worth naming in a log line,
// plus the 3GPP private error types an ePDG sends.  IANA reserves 8192-16383
// for private use, and 3GPP TS 24.302 clause 8.1.2.2 (table 8.1.2.2-1) assigns
// part of it; an ePDG refusing the PDN connection after EAP success answers
// with one of these, so they are not vendor-specific.  Anything else is
// reported as unassigned rather than implying the number has a standard meaning.
func ikeNotifyName(kind uint16) string {
	if name, ok := threeGPPPrivateErrorNames[kind]; ok {
		return name
	}
	switch {
	case kind >= 15500 && kind <= 15599:
		return "3GPP TS 24.502 private error type"
	case kind >= 8192 && kind < 16384:
		return "private error range; not assigned by 3GPP TS 24.302"
	}
	switch kind {
	case 1:
		return "UNSUPPORTED_CRITICAL_PAYLOAD"
	case 4:
		return "INVALID_IKE_SPI"
	case 5:
		return "INVALID_MAJOR_VERSION"
	case 7:
		return "INVALID_SYNTAX"
	case 9:
		return "INVALID_MESSAGE_ID"
	case 11:
		return "INVALID_SPI"
	case 14:
		return "NO_PROPOSAL_CHOSEN"
	case 17:
		return "INVALID_KE_PAYLOAD"
	case 24:
		return "AUTHENTICATION_FAILED"
	case 34:
		return "SINGLE_PAIR_REQUIRED"
	case 35:
		return "NO_ADDITIONAL_SAS"
	case 36:
		return "INTERNAL_ADDRESS_FAILURE"
	case 37:
		return "FAILED_CP_REQUIRED"
	case 38:
		return "TS_UNACCEPTABLE"
	case 39:
		return "INVALID_SELECTORS"
	case 43:
		return "TEMPORARY_FAILURE"
	case 44:
		return "CHILD_SA_NOT_FOUND"
	default:
		return "unallocated by IANA"
	}
}

// threeGPPPrivateErrorNames is table 8.1.2.2-1 of 3GPP TS 24.302 V17.5.0.
var threeGPPPrivateErrorNames = map[uint16]string{
	8192:  "PDN_CONNECTION_REJECTION",
	8193:  "MAX_CONNECTION_REACHED",
	8241:  "SEMANTIC_ERROR_IN_THE_TFT_OPERATION",
	8242:  "SYNTACTICAL_ERROR_IN_THE_TFT_OPERATION",
	8244:  "SEMANTIC_ERRORS_IN_PACKET_FILTERS",
	8245:  "SYNTACTICAL_ERRORS_IN_PACKET_FILTERS",
	9000:  "NON_3GPP_ACCESS_TO_EPC_NOT_ALLOWED",
	9001:  "USER_UNKNOWN",
	9002:  "NO_APN_SUBSCRIPTION",
	9003:  "AUTHORIZATION_REJECTED",
	9006:  "ILLEGAL_ME",
	10500: "NETWORK_FAILURE",
	11001: "RAT_TYPE_NOT_ALLOWED",
	11005: "IMEI_NOT_ACCEPTED",
	11011: "PLMN_NOT_ALLOWED",
	11055: "UNAUTHENTICATED_EMERGENCY_NOT_SUPPORTED",
}

func notifyProtocolID(item payload) uint8 {
	if len(item.Body) < 1 {
		return 0
	}
	return item.Body[0]
}

func notifySPI(item payload) []byte {
	if len(item.Body) < 4 {
		return nil
	}
	spiSize := int(item.Body[1])
	if 4+spiSize > len(item.Body) {
		return nil
	}
	return item.Body[4 : 4+spiSize]
}
