// Command kindpeer serves one fixed HTTP response on an ephemeral userspace
// WireGuard peer for the kind CI workflow. It never forwards traffic.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected a temporary directory")
	}
	if err := serve(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func serve(dir string) error {
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ip := netip.MustParseAddr("10.44.0.7")
	tun, network, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1420)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))
	defer dev.Close()
	cfg := fmt.Sprintf(
		"private_key=%x\nlisten_port=51829\npublic_key=%x\nallowed_ip=10.44.0.2/32\n",
		peer.Bytes(),
		client.PublicKey().Bytes(),
	)
	if err = dev.IpcSet(cfg); err != nil {
		return err
	}
	if err = dev.Up(); err != nil {
		return err
	}
	ln, err := network.ListenTCPAddrPort(netip.AddrPortFrom(ip, 80))
	if err != nil {
		return err
	}
	defer ln.Close()
	write := func(name string, data []byte) error {
		return os.WriteFile(
			filepath.Join(dir, name),
			[]byte(base64.StdEncoding.EncodeToString(data)),
			0o600,
		)
	}
	if err = write("privateKey", client.Bytes()); err != nil {
		return err
	}
	if err = write("peer.pub", peer.PublicKey().Bytes()); err != nil {
		return err
	}
	server := http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "alcatraz-kind-ok") },
		),
	}
	return server.Serve(ln)
}
