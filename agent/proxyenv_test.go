package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

// The CA handed to tools must be a union bundle (system roots + MITM CA),
// not the MITM cert alone: hosts the recording proxy tunnels through with
// real certificates (passthrough) would fail verification otherwise.
func TestProxyEnvUnionBundle(t *testing.T) {
	dir := t.TempDir()
	mitmPEM := []byte("-----BEGIN CERTIFICATE-----\nmitm\n-----END CERTIFICATE-----\n")
	mitmPath := filepath.Join(dir, "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(mitmPath, mitmPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	sysPath := filepath.Join(dir, "ca-certificates.crt")
	sysPEM := []byte("-----BEGIN CERTIFICATE-----\nsystem\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(sysPath, sysPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	saved := systemCABundlePaths
	systemCABundlePaths = []string{sysPath}
	t.Cleanup(func() { systemCABundlePaths = saved })

	env := proxyEnv("http://127.0.0.1:8788", mitmPath)
	wantCA := filepath.Join(dir, "ca-bundle.pem")
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, "SSL_CERT_FILE=") {
			found = true
			if e != "SSL_CERT_FILE="+wantCA {
				t.Fatalf("SSL_CERT_FILE = %q, want union bundle %q (env=%v)", e, wantCA, env)
			}
		}
	}
	if !found {
		t.Fatalf("proxyEnv injected no CA vars: %v", env)
	}
	bundle, err := os.ReadFile(wantCA)
	if err != nil {
		t.Fatal(err)
	}
	if want := append(bytes.Clone(sysPEM), mitmPEM...); !bytes.Equal(bundle, want) {
		t.Fatalf("union bundle = %q, want system+MITM %q", bundle, want)
	}
	// Unreadable MITM cert: env falls back to the path as given.
	env = proxyEnv("http://127.0.0.1:8788", filepath.Join(dir, "missing.pem"))
	for _, e := range env {
		if strings.HasPrefix(e, "SSL_CERT_FILE=") && e != "SSL_CERT_FILE="+filepath.Join(dir, "missing.pem") {
			t.Fatalf("missing-CA SSL_CERT_FILE = %q, want path unchanged", e)
		}
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}

// Only the recording proxy (a CA is present) gets the pace marker; the global
// proxy of the capture-off path is passed as configured.
func TestProxyEnvMarksOnlyTheRecordingProxy(t *testing.T) {
	proxyVars := map[string]bool{"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true}
	check := func(env []string, want, what string) {
		t.Helper()
		n := 0
		for _, e := range env {
			if k, v, _ := strings.Cut(e, "="); proxyVars[strings.ToUpper(k)] {
				n++
				if v != want {
					t.Errorf("%s: %s, want %s", what, e, want)
				}
			}
		}
		if n != 6 {
			t.Errorf("%s: %d proxy variables, want 6", what, n)
		}
	}
	check(proxyEnv("http://127.0.0.1:8788", "/data/ca.pem"), "http://threatx-pace:threatx-pace@127.0.0.1:8788", "capture on")
	check(proxyEnv("http://u:p@10.0.0.1:3128", ""), "http://u:p@10.0.0.1:3128", "capture off")
}
