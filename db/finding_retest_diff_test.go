package db

import "testing"

func TestRetestDiff(t *testing.T) {
	cases := []struct {
		prev, cur *FindingRetest
		want      string
	}{
		{nil, &FindingRetest{Verdict: "reproduced"}, "first verdict: reproduced"},
		{&FindingRetest{Verdict: "reproduced"}, &FindingRetest{Verdict: "fixed"}, "reproduced → fixed"},
		{&FindingRetest{Verdict: "reproduced"}, &FindingRetest{Verdict: "reproduced"}, "unchanged: reproduced"},
		{&FindingRetest{Verdict: "reproduced"}, &FindingRetest{Verdict: ""}, ""},
		{nil, nil, ""},
	}
	for _, c := range cases {
		if got := RetestDiff(c.prev, c.cur); got != c.want {
			t.Errorf("RetestDiff = %q, want %q", got, c.want)
		}
	}
}
