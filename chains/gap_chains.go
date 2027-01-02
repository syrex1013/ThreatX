package chains

import (
	"context"

	"github.com/syrex1013/ThreatX/capability"
	"github.com/syrex1013/ThreatX/db"
)

// GapChain is re-exported from capability for callers in the chains package.
type GapChain = capability.GapChain

// ComputeGapChains cross-references open goal requirements, held capabilities,
// confirmed facts/findings, closed capabilities and failed angles and returns
// chains one capability short of closing an open goal.
func ComputeGapChains(ctx context.Context, d *db.DB, explorationID int64) ([]GapChain, error) {
	return capability.ComputeGapChains(ctx, d, explorationID)
}
