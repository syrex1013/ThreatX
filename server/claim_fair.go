package server

// claimLoad is one started task's claim pressure: running workers vs claimable
// open intents. Used to keep contested worker slots balanced across tasks.
type claimLoad struct {
	ID      string
	Running int
	Ready   int
}

// shouldYieldClaim reports whether this task should skip a claim this cycle so a
// less-loaded task with ready work can take a slot first (least-running-first).
func shouldYieldClaim(self claimLoad, others []claimLoad) bool {
	for _, o := range others {
		if o.ID == self.ID {
			continue
		}
		if o.Ready > 0 && o.Running < self.Running {
			return true
		}
	}
	return false
}
