package agent

import (
	"log/slog"

	"github.com/syrex1013/ThreatX/db"
)

// coverageOn reports whether asset-coverage tools stay available for this task.
// A nil store is the historical default (enabled). A database error is logged and
// treated as enabled so a transient read failure does not drop the tools mid-run.
func coverageOn(as *db.AssetStore, taskID int64) bool {
	if as == nil {
		return true
	}
	enabled, err := as.CoverageEnabled(taskID)
	if err != nil {
		slog.Warn("[coverage] reading the coverage flag failed; leaving coverage on", "task_id", taskID, "err", err)
		return true
	}
	return enabled
}

// capabilityStrictFor reports whether the task opted into capability-ledger
// strict mode. Fail-open (shadow) on any read problem: a database blip must
// never start rejecting intents mid-run.
func capabilityStrictFor(as *db.AssetStore, taskID int64) bool {
	if as == nil {
		return false
	}
	strict, err := as.CapabilityStrict(taskID)
	if err != nil {
		slog.Warn("[capability] reading capability_strict failed; staying in shadow mode", "task_id", taskID, "err", err)
		return false
	}
	return strict
}
