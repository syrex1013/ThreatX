package db

import "testing"

func TestResetAllRunningIntentsOnBootIgnoresFreshHeartbeat(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	id := addClaimIntent(t, a)
	token := claimIntentToken(t, a, id, "work#1")
	row := readClaimRow(t, d, id)
	if row.state != "running" || row.token.String != token {
		t.Fatalf("not running: %+v", row)
	}

	n, err := a.ResetAllRunningIntentsOnBoot()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("boot reset reclaimed %d, want 1", n)
	}
	row = readClaimRow(t, d, id)
	if row.state != "open" || row.token.Valid {
		t.Fatalf("after boot reset: %+v", row)
	}
	var owner *string
	if err := d.QueryRow(`SELECT owner FROM exploration_nodes WHERE id=$1`, id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != nil && *owner != "" {
		t.Fatalf("owner=%q, want NULL", *owner)
	}
}
