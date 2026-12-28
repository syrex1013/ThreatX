package cloudpivot

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeMetadataAWS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "PUT" && r.URL.Path == "/latest/api/token":
			_, _ = io.WriteString(w, "tok123")
		case r.Header.Get("X-aws-ec2-metadata-token") != "tok123":
			http.Error(w, "no token", 401)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			_, _ = io.WriteString(w, "my-role\n")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/my-role":
			_, _ = io.WriteString(w, `{"AccessKeyId":"AKIA123","SecretAccessKey":"secret","Token":"sess","Expiration":"2027-01-01T00:00:00Z"}`)
		case r.URL.Path == "/latest/meta-data/instance-id":
			_, _ = io.WriteString(w, "i-12345")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res := ProbeMetadata(context.Background(), srv.Client(), srv.URL, "aws")
	if res.Error != "" || res.Credentials == nil {
		t.Fatalf("metadata probe failed: %+v", res)
	}
	if res.Credentials.AccessKeyID != "AKIA123" || res.Credentials.Role != "my-role" || res.Identity["instance-id"] != "i-12345" {
		t.Fatalf("unexpected creds: %+v identity=%+v", res.Credentials, res.Identity)
	}
}

func TestSigV4AndListS3IAM(t *testing.T) {
	var auth, amzDate, s3Path, iamAction string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		amzDate = r.Header.Get("X-Amz-Date")
		if strings.Contains(auth, "/s3/aws4_request") {
			s3Path = r.URL.String()
			_, _ = io.WriteString(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>b1</Name><CreationDate>2026-01-01</CreationDate></Bucket><Bucket><Name>b2</Name></Bucket></Buckets></ListAllMyBucketsResult>`)
			return
		}
		iamAction = r.URL.Query().Get("Action")
		_, _ = io.WriteString(w, `<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListUsersResult><Members><member><UserName>alice</UserName><Arn>arn:aws:iam::1:user/alice</Arn></member></Users></ListUsersResult></ListUsersResponse>`)
	}))
	defer srv.Close()
	creds := &Credentials{Provider: "aws", AccessKeyID: "AKIA123", SecretAccessKey: "secret", SessionToken: "sess"}
	s3 := ListS3Buckets(context.Background(), srv.Client(), srv.URL, creds, "us-east-1")
	if s3.Error != "" || len(s3.Buckets) != 2 || s3.Buckets[0].Name != "b1" {
		t.Fatalf("s3 result = %+v", s3)
	}
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIA123/") || amzDate == "" || !strings.Contains(s3Path, "Action=ListBuckets") {
		t.Fatalf("sigv4 headers: auth=%q date=%q path=%q", auth, amzDate, s3Path)
	}
	iam := ListIAMUsers(context.Background(), srv.Client(), srv.URL, creds, "us-east-1")
	if iam.Error != "" || len(iam.Users) != 1 || iam.Users[0].UserName != "alice" || iamAction != "ListUsers" {
		t.Fatalf("iam result = %+v action=%q", iam, iamAction)
	}
	// Signing determinism check
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	if err := SigV4Sign(req, creds, "us-east-1", "s3", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req.Header.Get("Authorization"), "Signature=") {
		t.Fatal("missing signature")
	}
}

func TestProbeKubernetes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch r.URL.Path {
		case "/api/v1":
			_, _ = io.WriteString(w, `{"serverVersion":{"gitVersion":"v1.30.0"}}`)
		case "/api/v1/namespaces":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"default"}},{"metadata":{"name":"prod"}}]}`)
		case "/api/v1/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"web-1","namespace":"prod"}}]}`)
		case "/api/v1/secrets":
			_, _ = io.WriteString(w, `{"items":[{},{}]}`)
		}
	}))
	defer srv.Close()
	res := ProbeKubernetes(context.Background(), srv.Client(), srv.URL, "tok", nil)
	if res.Error != "" || res.Version != "v1.30.0" || len(res.Namespaces) != 2 || res.PodCount != 1 || res.Secrets != 2 {
		t.Fatalf("k8s result = %+v", res)
	}
	unauth := ProbeKubernetes(context.Background(), srv.Client(), srv.URL, "", nil)
	if unauth.Error == "" || unauth.Status != 401 {
		t.Fatalf("expected 401 without token: %+v", unauth)
	}
}
