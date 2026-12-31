package sliver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func TestLoadConfigErrors(t *testing.T) {
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "missing.cfg")); err == nil {
		t.Fatal("expected error for missing config")
	}
	bad := filepath.Join(t.TempDir(), "bad.cfg")
	_ = os.WriteFile(bad, []byte(`{"lhost":"sliver","lport":31337}`), 0o600)
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("expected error for config without mTLS material")
	}
}

// fakeServer answers the handful of RPCs the client wraps and records the
// bearer token it saw.
type fakeServer struct {
	rpcpb.UnimplementedSliverRPCServer
	gotToken string
}

func (f *fakeServer) GetVersion(ctx context.Context, _ *commonpb.Empty) (*clientpb.Version, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := md.Get("authorization"); len(v) > 0 {
			f.gotToken = v[0]
		}
	}
	return &clientpb.Version{Major: 1, Minor: 7, Patch: 3, Commit: "abc123"}, nil
}

func (f *fakeServer) GetSessions(_ context.Context, _ *commonpb.Empty) (*clientpb.Sessions, error) {
	return &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "s1", Name: "host1", Hostname: "victim"}}}, nil
}

func (f *fakeServer) GetBeacons(_ context.Context, _ *commonpb.Empty) (*clientpb.Beacons, error) {
	return &clientpb.Beacons{Beacons: []*clientpb.Beacon{{ID: "b1", Name: "beacon1", Interval: 60}}}, nil
}

func (f *fakeServer) GetJobs(_ context.Context, _ *commonpb.Empty) (*clientpb.Jobs, error) {
	return &clientpb.Jobs{Active: []*clientpb.Job{{ID: 1, Name: "http", Protocol: "http", Port: 80}}}, nil
}

func TestDialConfigMTLS(t *testing.T) {
	caPEM, caKey, caCert := mustCA(t)
	serverCertPEM, serverKeyPEM := mustLeaf(t, caCert, caKey, "sliver", true)
	clientCertPEM, clientKeyPEM := mustLeaf(t, caCert, caKey, "threatx", false)

	srvTLS, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{srvTLS}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(grpc.Creds(creds))
	fake := &fakeServer{}
	rpcpb.RegisterSliverRPCServer(srv, fake)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	port := lis.Addr().(*net.TCPAddr).Port
	cfg := &Config{
		Operator:      "threatx",
		LHost:         "127.0.0.1",
		LPort:         port,
		Token:         "tok-123",
		CACertificate: string(caPEM),
		Certificate:   string(clientCertPEM),
		PrivateKey:    string(clientKeyPEM),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := DialConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("DialConfig: %v", err)
	}
	defer client.Close()

	ver, err := client.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if ver != "v1.7.3 (abc123)" {
		t.Errorf("version = %q", ver)
	}
	if fake.gotToken != "Bearer tok-123" {
		t.Errorf("bearer token = %q", fake.gotToken)
	}
	sessions, err := client.Sessions(ctx)
	if err != nil || len(sessions) != 1 || sessions[0].GetID() != "s1" {
		t.Errorf("sessions = %+v, err=%v", sessions, err)
	}
	beacons, err := client.Beacons(ctx)
	if err != nil || len(beacons) != 1 || beacons[0].GetName() != "beacon1" {
		t.Errorf("beacons = %+v, err=%v", beacons, err)
	}
	jobs, err := client.Jobs(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].GetPort() != 80 {
		t.Errorf("jobs = %+v, err=%v", jobs, err)
	}
}

func TestDialConfigRejectsUntrustedServer(t *testing.T) {
	_, caKey, caCert := mustCA(t)
	otherCAPEM, _, _ := mustCA(t)
	serverCertPEM, serverKeyPEM := mustLeaf(t, caCert, caKey, "sliver", true)
	clientCertPEM, clientKeyPEM := mustLeaf(t, caCert, caKey, "threatx", false)

	srvTLS, _ := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{srvTLS}})))
	rpcpb.RegisterSliverRPCServer(srv, &fakeServer{})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	cfg := &Config{
		LHost: "127.0.0.1", LPort: lis.Addr().(*net.TCPAddr).Port, Token: "t",
		CACertificate: string(otherCAPEM), Certificate: string(clientCertPEM), PrivateKey: string(clientKeyPEM),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := DialConfig(ctx, cfg)
	if err == nil {
		defer client.Close()
		if _, verr := client.Version(ctx); verr == nil {
			t.Fatal("expected TLS verification failure against a foreign CA")
		}
	}
}

func mustCA(t *testing.T) ([]byte, *ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key, cert
}

func mustLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// TestLoadConfigRoundTrip guards the JSON shape against the sliver-server
// operator output.
func TestLoadConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "operator.cfg")
	raw, _ := json.Marshal(Config{Operator: "threatx", LHost: "sliver", LPort: 31337, Token: "t", CACertificate: "ca", Certificate: "c", PrivateKey: "k"})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.LHost != "sliver" || cfg.LPort != 31337 {
		t.Errorf("unexpected config: %+v", cfg)
	}
}

func TestImplantConfigFor(t *testing.T) {
	cfg, err := ImplantConfigFor(BuildSpec{Name: "x", C2URL: "http://sliver:80", Beacon: true, Interval: 30, Jitter: 5, Format: "shared"})
	if err != nil {
		t.Fatalf("ImplantConfigFor: %v", err)
	}
	if cfg.HTTPC2ConfigName != DefaultHTTPC2Profile {
		t.Errorf("HTTPC2ConfigName = %q", cfg.HTTPC2ConfigName)
	}
	if !cfg.IncludeHTTP || cfg.IncludeMTLS {
		t.Errorf("channel flags wrong: http=%v mtls=%v", cfg.IncludeHTTP, cfg.IncludeMTLS)
	}
	if cfg.BeaconInterval != 30e9 || cfg.BeaconJitter != 5e9 {
		t.Errorf("beacon timing = %d/%d", cfg.BeaconInterval, cfg.BeaconJitter)
	}
	if cfg.GOOS != "linux" || cfg.GOARCH != "amd64" {
		t.Errorf("defaults wrong: %s/%s", cfg.GOOS, cfg.GOARCH)
	}
	if cfg.Format.String() != "SHARED_LIB" {
		t.Errorf("format = %v", cfg.Format)
	}
	if _, err := ImplantConfigFor(BuildSpec{C2URL: ""}); err == nil {
		t.Error("empty c2_url accepted")
	}
	if _, err := ImplantConfigFor(BuildSpec{C2URL: "http://x:80", Format: "bogus"}); err == nil {
		t.Error("bogus format accepted")
	}
	m, err := ImplantConfigFor(BuildSpec{C2URL: "mtls://sliver:8888"})
	if err != nil || !m.IncludeMTLS || m.IncludeHTTP {
		t.Errorf("mtls config wrong: %+v err=%v", m, err)
	}
}
