package vowifi

import "testing"

// Globe's PLMN-derived ePDG name is NXDOMAIN on its authoritative servers and
// its ePDG rejects an explicit RFC 5998 EAP-only notify. The curated override
// must outrank the generated IPCC rule, including for SIMs whose ICCID is
// outside the bundle's prefix.
func TestResolveCarrierProfileGlobeOverride(t *testing.T) {
	for _, test := range []struct {
		name     string
		identity SIMIdentity
	}{
		{"bundle ICCID", SIMIdentity{ICCID: "89634210000000000000", HomeMCC: "515", HomeMNC: "02"}},
		{"other ICCID", SIMIdentity{ICCID: "89630210000000000000", HomeMCC: "515", HomeMNC: "02"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := ResolveCarrierProfile(test.identity)
			if profile.ID != "globe-ph-51502" || profile.AdvertiseEAPOnly ||
				profile.IKEProposal != IKEProposalModern || profile.IMSIPSecEncryption != "aes-cbc" {
				t.Fatalf("profile = %#v", profile)
			}
			// Globe's SBC answers a REGISTER carrying the placeholder PANI
			// (i-wlan-node-id=ffffffffffff) with 403 "Service not allowed in
			// this location" / Warning 399 SBC "HMR Deny".
			if profile.PANIEnabled == nil || *profile.PANIEnabled {
				t.Fatalf("Globe PANI must be disabled, got %v", profile.PANIEnabled)
			}
			epdg, err := DeriveEPDG(test.identity)
			if err != nil || epdg != "weconnect.globe.com.ph" {
				t.Fatalf("DeriveEPDG = %q, %v; want weconnect.globe.com.ph", epdg, err)
			}
		})
	}
}

// The Globe override replaces the host network's rule only; an MVNO selected
// by GID1 on Globe's PLMN keeps its own, more specific bundle rule.
func TestResolveCarrierProfileGlobeMVNOKeepsBundleRule(t *testing.T) {
	profile := ResolveCarrierProfile(SIMIdentity{HomeMCC: "515", HomeMNC: "02", GID1: "636F6E6E65637431"})
	if profile.ID == "globe-ph-51502" {
		t.Fatalf("GID1-selected MVNO resolved to the Globe host override: %#v", profile)
	}
}
