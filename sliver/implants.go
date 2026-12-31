package sliver

import (
	"fmt"
	"strings"

	"github.com/bishopfox/sliver/protobuf/clientpb"
)

// DefaultHTTPC2Profile is the http-c2 implant profile sliver creates at server
// startup (constants.DefaultC2Profile); Generate requires it to be named.
const DefaultHTTPC2Profile = "default"

// BuildSpec describes one implant/beacon build request.
type BuildSpec struct {
	Name     string
	OS       string
	Arch     string
	Format   string
	C2URL    string
	Beacon   bool
	Interval int64 // seconds
	Jitter   int64 // seconds
}

// FormatOf maps a user format name onto clientpb.OutputFormat.
func FormatOf(s string) (clientpb.OutputFormat, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "executable", "exe", "bin":
		return clientpb.OutputFormat_EXECUTABLE, true
	case "shared", "shared_lib", "shared-lib", "dll", "so", "dylib":
		return clientpb.OutputFormat_SHARED_LIB, true
	case "shellcode":
		return clientpb.OutputFormat_SHELLCODE, true
	case "service":
		return clientpb.OutputFormat_SERVICE, true
	}
	return clientpb.OutputFormat_EXECUTABLE, false
}

// ImplantConfigFor validates spec and builds the sliver ImplantConfig: the C2
// URL sets the channel (http/https or mtls), the beacon fields carry seconds as
// nanoseconds, and the default http-c2 profile is always named.
func ImplantConfigFor(spec BuildSpec) (*clientpb.ImplantConfig, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = "implant"
	}
	_ = name
	osName := strings.TrimSpace(spec.OS)
	if osName == "" {
		osName = "linux"
	}
	arch := strings.TrimSpace(spec.Arch)
	if arch == "" {
		arch = "amd64"
	}
	c2URL := strings.TrimSpace(spec.C2URL)
	if c2URL == "" {
		return nil, fmt.Errorf("c2_url is required (e.g. http://sliver:80)")
	}
	format, ok := FormatOf(spec.Format)
	if !ok {
		return nil, fmt.Errorf("unsupported format %q (executable|shared|shellcode|service)", spec.Format)
	}
	interval := spec.Interval
	if interval <= 0 {
		interval = 60
	}
	jitter := spec.Jitter
	if jitter < 0 {
		jitter = 0
	}
	lowerURL := strings.ToLower(c2URL)
	cfg := &clientpb.ImplantConfig{
		GOOS:             osName,
		GOARCH:           arch,
		Format:           format,
		IsBeacon:         spec.Beacon,
		BeaconInterval:   interval * 1e9,
		BeaconJitter:     jitter * 1e9,
		HTTPC2ConfigName: DefaultHTTPC2Profile,
		IncludeHTTP:      strings.HasPrefix(lowerURL, "http://") || strings.HasPrefix(lowerURL, "https://"),
		IncludeMTLS:      strings.HasPrefix(lowerURL, "mtls://"),
		C2:               []*clientpb.ImplantC2{{URL: c2URL, Priority: 0}},
	}
	return cfg, nil
}
