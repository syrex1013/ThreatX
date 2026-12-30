// Package oob implements a task-scoped out-of-band (OOB) HTTP callback server
// for blind-vulnerability confirmation. A token is issued to one task, the URL
// is handed to a worker to embed in a blind payload, and a hit is correlated by
// token and request hash. A callback hit is recorded evidence, never proof of a
// vulnerability on its own: the caller still has to confirm the impact.
package oob

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Hit is one recorded callback request.
type Hit struct {
	Token        string    `json:"token"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Remote       string    `json:"remote"`
	UserAgent    string    `json:"user_agent,omitempty"`
	RequestHash  string    `json:"request_hash"`
	ResponseHash string    `json:"response_hash"`
	At           time.Time `json:"at"`
}

// Token is one issued callback token.
type Token struct {
	Value     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	Hits      []Hit     `json:"hits"`
}

// Server is a task-scoped OOB callback listener. By default it binds loopback.
type Server struct {
	mu         sync.Mutex
	addr       string
	publicBase string
	tokens     map[string]*Token
	maxHits    int
	now        func() time.Time
	srv        *http.Server
}

// NewServer builds a listener bound to addr (default 127.0.0.1:0). The
// optional publicBase rewrites the advertised token URL: loopback-bound
// callbacks are only reachable from this host, so a deployment that expects
// callbacks from external targets advertises its own base
// (e.g. http://oob.internal:9000) while the listener stays local.
func NewServer(addr string, publicBase ...string) *Server {
	if strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:0"
	}
	s := &Server{addr: addr, publicBase: strings.Join(publicBase, ""), tokens: map[string]*Token{}, maxHits: 200, now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	s.srv = &http.Server{Handler: mux}
	return s
}

// Start binds the listener and serves in the background, returning the
// loopback base URL (e.g. http://127.0.0.1:PORT). The caller closes the server
// with Close.
func (s *Server) Start() (string, error) {
	ln, err := netListen(s.addr)
	if err != nil {
		return "", err
	}
	s.addr = ln.Addr().String()
	go func() { _ = s.srv.Serve(ln) }()
	return "http://" + s.addr, nil
}

// Close stops the listener.
func (s *Server) Close() error { return s.srv.Close() }

// tokenURL is the URL a payload embeds. It advertises publicBase when set so
// external targets can reach the callback; otherwise the loopback address.
func (s *Server) tokenURL(val string) string {
	if b := strings.TrimRight(s.publicBase, "/"); b != "" {
		return b + "/" + val
	}
	return "http://" + s.addr + "/" + val
}

// Issue creates an unguessable token for one task and returns it, with its URL
// (base + "/" + token) and expiry. Tokens are task-scoped: a token from one
// task is never visible to another.
func (s *Server) Issue(taskID int64, ttl time.Duration) (Token, error) {
	if taskID <= 0 {
		return Token{}, fmt.Errorf("oob: task id required")
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return Token{}, err
	}
	val := hex.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked()
	t := &Token{Value: val, TaskID: taskID, URL: s.tokenURL(val), ExpiresAt: s.now().Add(ttl)}
	s.tokens[val] = t
	return *t, nil
}

// Hits returns the recorded hits for one token, task-scoped. An expired or
// unknown token yields an empty list.
func (s *Server) Hits(taskID int64, token string) []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked()
	t, ok := s.tokens[token]
	if !ok || t.TaskID != taskID {
		return nil
	}
	out := make([]Hit, len(t.Hits))
	copy(out, t.Hits)
	return out
}

// Tokens returns a task's issued tokens, newest last.
func (s *Server) Tokens(taskID int64) []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked()
	var out []Token
	for _, t := range s.tokens {
		if t.TaskID == taskID {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(out[j].ExpiresAt) })
	return out
}

// cleanupLocked drops expired tokens. Callers hold s.mu.
func (s *Server) cleanupLocked() {
	now := s.now()
	for k, t := range s.tokens {
		if now.After(t.ExpiresAt) {
			delete(s.tokens, k)
		}
	}
}

func netListen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

func hashOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	token := strings.Trim(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if token == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked()
	t, ok := s.tokens[token]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	reqHash := hashOf(r.Method, r.URL.String(), string(body))
	respHash := hashOf("204")
	hit := Hit{
		Token: token, Method: r.Method, Path: r.URL.Path,
		Remote: remoteHost(r), UserAgent: r.UserAgent(),
		RequestHash: reqHash, ResponseHash: respHash, At: s.now(),
	}
	if len(t.Hits) < s.maxHits {
		t.Hits = append(t.Hits, hit)
	}
	w.WriteHeader(http.StatusNoContent)
}
