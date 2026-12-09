package source_test

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/source"
)

func buildProxyV2IPv4(srcIP [4]byte, srcPort uint16, dstIP [4]byte, dstPort uint16) []byte {
	hdr := make([]byte, 28)
	copy(hdr[0:12], []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A})
	hdr[12] = 0x21 // v2 + PROXY
	hdr[13] = 0x11 // AF_INET + STREAM
	binary.BigEndian.PutUint16(hdr[14:16], 12)
	copy(hdr[16:20], srcIP[:])
	copy(hdr[20:24], dstIP[:])
	binary.BigEndian.PutUint16(hdr[24:26], srcPort)
	binary.BigEndian.PutUint16(hdr[26:28], dstPort)
	return hdr
}

func TestWrapListener_ProxyProtocolV2(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	ln, err := source.WrapListener(rawLn, &v1alpha1.SourcePolicy{
		CIDRs: []string{"192.168.10.0/24"},
		ProxyProtocol: &v1alpha1.ProxyProtocolSpec{
			Version:        "v2",
			TrustedProxies: []string{"127.0.0.1/32"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	// 1. Disallowed client IP inside PROXY v2 must be rejected.
	cBad, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cBad.Write(
		buildProxyV2IPv4([4]byte{10, 0, 0, 5}, 12345, [4]byte{192, 168, 50, 10}, 8443),
	)
	_ = cBad.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = cBad.Read(make([]byte, 1))
	_ = cBad.Close()

	// 2. Allowed client IP from trusted proxy succeeds and preserves payload.
	cGood, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cGood.Close()
	_, _ = cGood.Write(
		buildProxyV2IPv4([4]byte{192, 168, 10, 42}, 54321, [4]byte{192, 168, 50, 10}, 8443),
	)
	_, _ = cGood.Write([]byte("ping"))

	select {
	case srvConn := <-accepted:
		defer srvConn.Close()
		if got := srvConn.RemoteAddr().String(); got != "192.168.10.42:54321" {
			t.Fatalf("unexpected client RemoteAddr: %q", got)
		}
		cc := srvConn.(*source.ClientConn)
		if cc.ProxyIP().String() != "127.0.0.1" {
			t.Fatalf("unexpected ProxyIP: %v", cc.ProxyIP())
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srvConn, buf); err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if string(buf) != "ping" {
			t.Fatalf("unexpected payload: %q", string(buf))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accepted connection")
	}
}
