package sandbox

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// DNS forwarding for worker containers.
//
// Workers sit on a per-task internal network with no NAT and no upstream
// resolver: Docker's embedded DNS (127.0.0.11) answers container names but
// returns empty results for external names on internal networks, so dig /
// getent / nss-based tools in the worker cannot resolve anything (HTTP(S)
// via the proxy still works because the proxy resolves names itself). The
// egress proxy is the only container bridging the task network and the
// egress network, so it also serves as the workers' DNS upstream: a tiny
// UDP+TCP forwarder handing queries to the proxy namespace's embedded
// resolver (127.0.0.11), which forwards external names normally.

const dnsUpstreamTimeout = 5 * time.Second

// StartDNSForwarder binds addr (UDP+TCP) and forwards every query to
// upstream, in the background until ctx is cancelled. It returns the bound
// UDP address (for tests / logging) or the listen error; callers should log
// and continue without DNS forwarding rather than fail the proxy.
func StartDNSForwarder(ctx context.Context, addr, upstream string) (net.Addr, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("dns listen udp %s: %w", addr, err)
	}
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("dns listen tcp %s: %w", addr, err)
	}
	go func() {
		<-ctx.Done()
		udpConn.Close()
		tcpLn.Close()
	}()
	go serveDNSUDP(udpConn, upstream)
	go serveDNSTCP(tcpLn, upstream)
	return udpConn.LocalAddr(), nil
}

func serveDNSUDP(conn *net.UDPConn, upstream string) {
	buf := make([]byte, 65535)
	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			resp, err := forwardDNSQuery("udp", upstream, query)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(resp, client)
		}()
	}
}

func serveDNSTCP(ln net.Listener, upstream string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleDNSConn(conn, upstream)
	}
}

func handleDNSConn(conn net.Conn, upstream string) {
	defer conn.Close()
	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp, err := forwardDNSQuery("tcp", upstream, query)
		if err != nil {
			return
		}
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		if _, err := conn.Write(out[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// forwardDNSQuery sends one raw DNS packet to the upstream over network
// ("udp" framing is the packet itself; "tcp" uses the 2-byte length prefix)
// and returns the raw response packet.
func forwardDNSQuery(network, upstream string, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout(network, upstream, dnsUpstreamTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsUpstreamTimeout))
	if network == "tcp" {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if network == "tcp" {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}
	resp := make([]byte, 65535)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}
