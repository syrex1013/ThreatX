// Package protocols provides safe, read-only probes for 15 middleware
// protocols. Each adapter declares its dependencies, target expectations and
// bounded timeout, and returns structured evidence. Network access is supplied
// by the caller's dialer so target-gate/scope checks stay in the agent layer.
package protocols

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Adapter describes one protocol probe.
type Adapter struct {
	Name         string   `json:"name"`
	DefaultPorts []int    `json:"default_ports"`
	Dependencies []string `json:"dependencies,omitempty"`
	SafeReadOnly bool     `json:"safe_read_only"`
	// probe payload and whether to wait for a banner.
	payload  []byte
	httpLike bool
}

// DialFunc dials the target (scope-gated in callers). Mirrors net.Dialer.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Result is probe evidence for one protocol/target.
type Result struct {
	Protocol  string `json:"protocol"`
	Addr      string `json:"addr"`
	Reachable bool   `json:"reachable"`
	Banner    string `json:"banner,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Adapters returns the 15 supported middleware protocol adapters.
func Adapters() []Adapter {
	return []Adapter{
		{Name: "mqtt", DefaultPorts: []int{1883, 8883}, SafeReadOnly: true, payload: mqttConnect()},
		{Name: "amqp", DefaultPorts: []int{5672, 5671}, SafeReadOnly: true, payload: []byte("AMQP\x00\x00\x09\x01")},
		{Name: "kafka", DefaultPorts: []int{9092, 9093}, SafeReadOnly: true, payload: kafkaMetadata()},
		{Name: "redis", DefaultPorts: []int{6379}, SafeReadOnly: true, payload: []byte("*1\r\n$4\r\nPING\r\n")},
		{Name: "memcached", DefaultPorts: []int{11211}, SafeReadOnly: true, payload: []byte("version\r\n")},
		{Name: "mongodb", DefaultPorts: []int{27017}, SafeReadOnly: true, payload: mongoIsMaster()},
		{Name: "mysql", DefaultPorts: []int{3306}, SafeReadOnly: true, payload: nil},
		{Name: "postgres", DefaultPorts: []int{5432}, SafeReadOnly: true, payload: pgSSLRequest()},
		{Name: "elasticsearch", DefaultPorts: []int{9200}, SafeReadOnly: true, httpLike: true, payload: []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")},
		{Name: "rabbitmq-mgmt", DefaultPorts: []int{15672}, SafeReadOnly: true, httpLike: true, payload: []byte("GET /api/overview HTTP/1.0\r\nHost: localhost\r\n\r\n")},
		{Name: "zookeeper", DefaultPorts: []int{2181}, SafeReadOnly: true, payload: []byte("ruok")},
		{Name: "etcd", DefaultPorts: []int{2379}, SafeReadOnly: true, httpLike: true, payload: []byte("GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n")},
		{Name: "consul", DefaultPorts: []int{8500}, SafeReadOnly: true, httpLike: true, payload: []byte("GET /v1/agent/self HTTP/1.0\r\nHost: localhost\r\n\r\n")},
		{Name: "cassandra", DefaultPorts: []int{9042}, SafeReadOnly: true, payload: []byte{0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}},
		{Name: "nats", DefaultPorts: []int{4222}, SafeReadOnly: true, payload: nil},
	}
}

// Lookup finds an adapter by lowercase name.
func Lookup(name string) (Adapter, bool) {
	for _, a := range Adapters() {
		if a.Name == strings.ToLower(strings.TrimSpace(name)) {
			return a, true
		}
	}
	return Adapter{}, false
}

// Probe dials addr, writes the adapter's read-only probe and reads a bounded
// banner. It never retries and never writes after the probe.
func Probe(ctx context.Context, dial DialFunc, name, addr string, timeout time.Duration) (Result, error) {
	a, ok := Lookup(name)
	if !ok {
		return Result{}, fmt.Errorf("protocols: unknown protocol %q", name)
	}
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := Result{Protocol: a.Name, Addr: addr}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	res.Reachable = true
	if len(a.payload) > 0 {
		if _, err := conn.Write(a.payload); err != nil {
			res.Error = err.Error()
			return res, nil
		}
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if n > 0 {
		res.Banner = sanitizeBanner(buf[:n])
	} else if err != nil && err != io.EOF {
		res.Error = err.Error()
	}
	return res, nil
}

func sanitizeBanner(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 32 || r > 126 {
			return '.'
		}
		return r
	}, string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.TrimSpace(s)
}

func mqttConnect() []byte {
	// MQTT 3.1.1 CONNECT with clean session, 10s keepalive, client id "threatx".
	clientID := []byte("threatx")
	payload := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 10, 0, byte(len(clientID))}
	payload = append(payload, clientID...)
	return append([]byte{0x10, byte(len(payload))}, payload...)
}

func kafkaMetadata() []byte {
	// ApiVersions request v0 with client id "threatx".
	client := []byte("threatx")
	var b []byte
	b = append(b, 0, 0, 0, 0) // size placeholder
	b = binary.BigEndian.AppendUint16(b, 18)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(client)))
	b = append(b, client...)
	binary.BigEndian.PutUint32(b[0:4], uint32(len(b)-4))
	return b
}

func mongoIsMaster() []byte {
	// Minimal OP_QUERY to admin.$cmd for isMaster.
	doc := []byte("\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00")
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(16+len(doc)))
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 2004)
	b = binary.LittleEndian.AppendUint32(b, 0)
	for _, c := range []byte("admin.$cmd\x00") {
		b = append(b, c)
	}
	b = append(b, 0, 0, 0, 0) // numberToReturn placeholder
	b = append(b, doc...)
	return b
}

func pgSSLRequest() []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, 8)
	b = binary.BigEndian.AppendUint32(b, 80877103)
	return b
}
