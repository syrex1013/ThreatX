package db

import (
	"net/http"

	"github.com/syrex1013/ThreatX/proof"
)

// The CORS/origin validation implementation lives in the shared proof package;
// these wrappers keep the existing db API for callers and tests.

func ValidateBrowserOrigin(raw string) error { return proof.ValidateBrowserOrigin(raw) }

func ValidateCORSProof(reqHeaders, respHeaders http.Header) error {
	return proof.ValidateCORSProof(reqHeaders, respHeaders)
}

func ValidateCORSProofHeads(reqHead, respHead string) error {
	return proof.ValidateCORSProofHeads(reqHead, respHead)
}

func IsCORSFinding(vulnClass string) bool { return proof.IsCORSFinding(vulnClass) }
