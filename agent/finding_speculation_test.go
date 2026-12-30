package agent

import "testing"

func TestSpeculativeFindingMarker(t *testing.T) {
	cases := []struct {
		summary string
		want    string
	}{
		{"Command injection likely present on h5.bitmart.com mobile endpoints", "likely"},
		{"Open redirect probably works on the login page", "probably"},
		{"Pattern analysis suggests shared injection surface", "pattern analysis"},
		{"Command injection on api.bitmart.com root endpoint with WAF bypass via base64 encoding", ""},
		{"Metabase setup-token disclosure on internal.stats.coin.space", ""},
	}
	for _, tc := range cases {
		if got := speculativeFindingMarker(tc.summary); got != tc.want {
			t.Errorf("speculativeFindingMarker(%q) = %q, want %q", tc.summary, got, tc.want)
		}
	}
}
