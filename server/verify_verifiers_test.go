package server

import (
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestVerifierTransition(t *testing.T) {
	tests := []struct {
		name          string
		verdict       string
		currentStatus string
		poe           int
		wantWrite     bool
		wantStatus    string
		wantPOE       int
	}{
		{
			name: "verified raises proof level to minimum",
			verdict: "verified", currentStatus: db.VerificationUnverified, poe: 1,
			wantWrite: true, wantStatus: db.VerificationVerified, wantPOE: verificationMinPOE,
		},
		{
			name: "verified preserves higher proof level",
			verdict: "verified", currentStatus: db.VerificationUnverified, poe: 5,
			wantWrite: true, wantStatus: db.VerificationVerified, wantPOE: 5,
		},
		{
			name: "negative verdict clears verified state",
			verdict: "not_vulnerable", currentStatus: db.VerificationVerified, poe: 4,
			wantWrite: true, wantStatus: db.VerificationFalsePositive, wantPOE: 4,
		},
		{
			name: "negative verdict marks other state false positive",
			verdict: "not_vulnerable", currentStatus: db.VerificationUnverified, poe: 2,
			wantWrite: true, wantStatus: db.VerificationFalsePositive, wantPOE: 2,
		},
		{
			name: "inconclusive preserves prior state",
			verdict: "inconclusive", currentStatus: db.VerificationVerified, poe: 3,
			wantWrite: false, wantStatus: db.VerificationVerified, wantPOE: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			write, status, poe := verifierTransition(tt.verdict, tt.currentStatus, tt.poe)
			if write != tt.wantWrite || status != tt.wantStatus || poe != tt.wantPOE {
				t.Fatalf("verifierTransition() = (%t, %q, %d), want (%t, %q, %d)", write, status, poe, tt.wantWrite, tt.wantStatus, tt.wantPOE)
			}
		})
	}
}
