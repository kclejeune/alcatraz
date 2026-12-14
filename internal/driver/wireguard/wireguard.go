package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	config "github.com/kclejeune/alcatraz/api/overlay/wireguard"
	"github.com/kclejeune/alcatraz/internal/driver"
)

const (
	driverName = "wireguard"
	defaultMTU = 1420
)

func init() {
	driver.Register(driverName, func() driver.Driver {
		return New()
	})
}

type (
	Config     = config.Config
	PeerConfig = config.PeerConfig
	SecretRef  = config.SecretRef
)

func (*Driver) Validate(raw json.RawMessage) error { return config.Validate(raw) }

// Driver implements driver.Driver using wireguard-go + tun/netstack in pure userspace.
type Driver struct {
	mu       sync.Mutex
	dev      *device.Device
	tnet     *netstack.Net
	prefixes []netip.Prefix
	addrs    []netip.Addr
	hosts    map[string]netip.Addr
	peers    int
	closed   bool
}

// New constructs a new WireGuard driver instance.
func New() *Driver {
	return &Driver{}
}

func (d *Driver) Name() string        { return driverName }
func (d *Driver) Class() driver.Class { return driver.Userspace }
func (d *Driver) Capabilities() driver.Caps {
	return driver.Caps{
		Ephemeral:  false,
		Deregister: false,
		ControlURL: false,
	}
}

func (d *Driver) Up(
	ctx context.Context,
	raw json.RawMessage,
	creds driver.Credentials,
	_ driver.StateStore,
) error {
	cfg, addrs, prefixes, err := config.Parse(raw)
	if err != nil {
		return err
	}

	privHex, err := config.DecodeKey(strings.TrimSpace(string(creds.Raw)))
	if err != nil {
		return fmt.Errorf("wireguard private key: %w", err)
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}

	tunDev, tnet, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		return fmt.Errorf("create wireguard netstack TUN: %w", err)
	}

	dev := device.NewDevice(
		tunDev,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)

	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\n", privHex)

	for i, peer := range cfg.Peers {
		pubHex, err := config.DecodeKey(peer.PublicKey)
		if err != nil {
			dev.Close()
			return fmt.Errorf("wireguard peer[%d] public key: %w", i, err)
		}
		fmt.Fprintf(&uapi, "public_key=%s\n", pubHex)

		if peer.PresharedKeyRef != nil {
			if strings.TrimSpace(peer.PresharedKeyRef.Name) == "" {
				dev.Close()
				return fmt.Errorf("wireguard peer[%d]: presharedKeyRef.name is required", i)
			}
			if creds.ResolveSecret == nil {
				dev.Close()
				return fmt.Errorf(
					"wireguard peer[%d]: secret resolver required for presharedKeyRef",
					i,
				)
			}
			pskRaw, err := creds.ResolveSecret(peer.PresharedKeyRef.Name, peer.PresharedKeyRef.Key)
			if err != nil {
				dev.Close()
				return fmt.Errorf("wireguard peer[%d] presharedKeyRef: %w", i, err)
			}
			pskHex, err := config.DecodeKey(string(pskRaw))
			if err != nil {
				dev.Close()
				return fmt.Errorf("wireguard peer[%d] preshared key: %w", i, err)
			}
			if pskHex == strings.Repeat("00", 32) {
				dev.Close()
				return fmt.Errorf(
					"wireguard peer[%d] preshared key must not be all zeros",
					i,
				)
			}
			fmt.Fprintf(&uapi, "preshared_key=%s\n", pskHex)
		}

		if peer.Endpoint != "" {
			resolvedEP, err := resolveEndpointOnce(ctx, peer.Endpoint)
			if err != nil {
				dev.Close()
				return fmt.Errorf("wireguard peer[%d] endpoint %q: %w", i, peer.Endpoint, err)
			}
			fmt.Fprintf(&uapi, "endpoint=%s\n", resolvedEP)
		}
		for _, cidr := range peer.AllowedIPs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				dev.Close()
				return fmt.Errorf("wireguard peer[%d] allowedIP %q: %w", i, cidr, err)
			}
			fmt.Fprintf(&uapi, "allowed_ip=%s\n", p.Masked().String())
		}
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
		}
	}

	if err := dev.IpcSet(uapi.String()); err != nil {
		dev.Close()
		return fmt.Errorf("wireguard configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("wireguard device up: %w", err)
	}

	hosts := make(map[string]netip.Addr, len(cfg.Hosts))
	for k, v := range cfg.Hosts {
		a, _ := netip.ParseAddr(v)
		hosts[config.NormalizeHost(k)] = a.Unmap()
	}

	d.mu.Lock()
	d.dev = dev
	d.tnet = tnet
	d.prefixes = prefixes
	d.addrs = addrs
	d.hosts = hosts
	d.peers = len(cfg.Peers)
	d.closed = false
	d.mu.Unlock()
	return nil
}

func (d *Driver) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	tnet := d.tnet
	d.mu.Unlock()
	if tnet == nil {
		return nil, errors.New("wireguard driver is not up")
	}
	return tnet.DialContext(ctx, network, addr)
}

// Resolve looks up host strictly in the static wireguard.hosts map (never via host DNS).
func (d *Driver) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	addr, ok := d.hosts[config.NormalizeHost(host)]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("host %q not found in wireguard static hosts", host)
	}
	return []netip.Addr{addr}, nil
}

// Peers returns configured static hosts for Admin UI target discovery.
func (d *Driver) Peers(_ context.Context) ([]driver.PeerInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]driver.PeerInfo, 0, len(d.hosts))
	for name, addr := range d.hosts {
		out = append(out, driver.PeerInfo{
			Name:   name,
			IPs:    []string{addr.String()},
			Static: true,
		})
	}
	return out, nil
}

func (d *Driver) Prefixes() []netip.Prefix {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]netip.Prefix, len(d.prefixes))
	copy(out, d.prefixes)
	return out
}

func (d *Driver) Status() driver.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev == nil || d.closed {
		return driver.Status{Up: false}
	}
	addrs := make([]netip.Addr, len(d.addrs))
	copy(addrs, d.addrs)
	return driver.Status{
		Up:           true,
		OverlayAddrs: addrs,
		PeerCount:    d.peers,
	}
}

func (d *Driver) Close(_ context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.dev == nil {
		return nil
	}
	d.closed = true
	d.dev.Close()
	d.dev = nil
	d.tnet = nil
	return nil
}

func (d *Driver) Deregister(_ context.Context) error {
	return nil
}

func resolveEndpointOnce(ctx context.Context, endpoint string) (string, error) {
	if err := config.ValidateEndpoint(endpoint); err != nil {
		return "", err
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), port), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IP addresses found for %q", host)
	}
	return net.JoinHostPort(ips[0].Unmap().String(), port), nil
}
