package wireguard_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/driver/conformance"
	"github.com/kclejeune/alcatraz/internal/driver/wireguard"
)

func generateKeyPair(t *testing.T) (privB64, privHex, pubB64, pubHex string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	// Clamp private key per Curve25519 spec.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	return base64.StdEncoding.EncodeToString(priv[:]),
		hex.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub[:]),
		hex.EncodeToString(pub[:])
}

// TestWireGuardConformance runs the full shared driver conformance suite against a live
// in-process WireGuard peer over localhost UDP with an echo server inside the peer's netstack.
func TestWireGuardConformance(t *testing.T) {
	cellPrivB64, _, _, cellPubHex := generateKeyPair(t)
	_, peerPrivHex, peerPubB64, _ := generateKeyPair(t)

	// Pick a free localhost UDP port for the test peer.
	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate UDP port: %v", err)
	}
	peerPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	// Spin up the remote WireGuard peer in pure userspace.
	peerIP := netip.MustParseAddr("10.44.0.1")
	peerTun, peerNet, err := netstack.CreateNetTUN([]netip.Addr{peerIP}, nil, 1420)
	if err != nil {
		t.Fatalf("peer CreateNetTUN: %v", err)
	}
	peerDev := device.NewDevice(
		peerTun,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer peerDev.Close()

	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\n", peerPrivHex)
	fmt.Fprintf(&uapi, "listen_port=%d\n", peerPort)
	fmt.Fprintf(&uapi, "public_key=%s\n", cellPubHex)
	fmt.Fprintf(&uapi, "allowed_ip=10.44.0.2/32\n")

	if err := peerDev.IpcSet(uapi.String()); err != nil {
		t.Fatalf("peer IpcSet: %v", err)
	}
	if err := peerDev.Up(); err != nil {
		t.Fatalf("peer Up: %v", err)
	}

	// Start a TCP echo server inside the remote peer's overlay netstack on 10.44.0.1:9000.
	ln, err := peerNet.ListenTCPAddrPort(netip.AddrPortFrom(peerIP, 9000))
	if err != nil {
		t.Fatalf("peer ListenTCPAddrPort: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfgBytes, err := json.Marshal(wireguard.Config{
		Addresses: []string{"10.44.0.2/32"},
		MTU:       1420,
		Peers: []wireguard.PeerConfig{
			{
				PublicKey:  peerPubB64,
				Endpoint:   fmt.Sprintf("127.0.0.1:%d", peerPort),
				AllowedIPs: []string{"10.44.0.0/24"},
			},
		},
		Hosts: map[string]string{
			"echo.lab": "10.44.0.1",
		},
	})
	if err != nil {
		t.Fatalf("marshal wireguard config: %v", err)
	}

	conformance.Run(t, conformance.SuiteConfig{
		NewDriver:    func() driver.Driver { return wireguard.New() },
		DriverConfig: cfgBytes,
		Credentials:  driver.Credentials{Raw: []byte(cellPrivB64)},
		EchoHost:     "echo.lab",
		EchoPort:     9000,
		OutsideIP:    "169.254.169.254",
		ScanInboundFn: func(ctx context.Context, overlayAddrs []netip.Addr) error {
			// Probe common ports on the cell's overlay address from the peer; none may accept.
			ports := []uint16{22, 80, 443, 8080, 8081, 8443, 9000, 9090}
			for _, addr := range overlayAddrs {
				for _, port := range ports {
					probeCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
					c, err := peerNet.DialContext(
						probeCtx,
						"tcp",
						netip.AddrPortFrom(addr, port).String(),
					)
					cancel()
					if err == nil {
						_ = c.Close()
						return fmt.Errorf(
							"unexpected open inbound TCP port %s:%d on cell",
							addr,
							port,
						)
					}
				}
			}
			return nil
		},
	})
}
