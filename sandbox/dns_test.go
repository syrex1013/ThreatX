package sandbox

import (
	"context"
	"net"
	"testing"
	"time"
)

// The forwarder must relay a worker's DNS packet to the upstream resolver
// and return its answer byte-for-byte (workers have no other DNS path).
func TestDNSForwarderRelaysToUpstream(t *testing.T) {
	upConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 65535)
		n, addr, err := upConn.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := append(append([]byte(nil), buf[:n]...), byte(0xAB))
		_, _ = upConn.WriteTo(resp, addr)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := StartDNSForwarder(ctx, "127.0.0.1:0", upConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("udp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(query)+1 || buf[n-1] != 0xAB {
		t.Fatalf("response = %x, want query + upstream marker byte", buf[:n])
	}
}
