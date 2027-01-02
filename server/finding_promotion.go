package server

import (
	"context"
	"fmt"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

// requireFindingPromotion refuses confirmed status until the finding has bound
// HTTP evidence and an independent verifier marked it verified.
func (s *Server) requireFindingPromotion(findingID int64) error {
	if s.m == nil || s.m.pg == nil {
		return fmt.Errorf("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("finding not found")
	}
	ok, err := s.m.pg.FindingHasHTTPEvidence(findingID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("confirming a finding requires bound HTTP request/response evidence")
	}
	if f.VerificationStatus != db.VerificationVerified && deterministicVerifierClass(f) != "" {
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		_, _ = s.runDeterministicVerifier(ctx, findingID)
		cancel()
		if refreshed, rerr := s.m.pg.GetFinding(findingID); rerr == nil && refreshed != nil {
			f = refreshed
		}
	}
	if f.VerificationStatus != db.VerificationVerified {
		s.autoVerifyRecordedFinding(findingID, f.Severity)
		return fmt.Errorf("confirming a finding requires independent verification; current status is %s", f.VerificationStatus)
	}
	return nil
}
