package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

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

// Config holds the wireguard driver-specific configuration block.
type Config struct {
	Addresses []string          `json:"addresses"`
	MTU       int               `json:"mtu,omitempty"`
	Peers     []PeerConfig      `json:"peers"`
	Hosts     map[string]string `json:"hosts,omitempty"`
}

// SecretRef identifies an optional per-peer secret (such as a WireGuard presharedKey).
type SecretRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// PeerConfig describes one WireGuard peer.
type PeerConfig struct {
	PublicKey           string     `json:"publicKey"`
	PresharedKeyRef     *SecretRef `json:"presharedKeyRef,omitempty"`
	Endpoint            string     `json:"endpoint,omitempty"`
	AllowedIPs          []string   `json:"allowedIPs"`
	PersistentKeepalive int        `json:"persistentKeepalive,omitempty"`
}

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

func (d *Driver) Validate(raw json.RawMessage) error {
	_, _, _, err := parseAndValidateConfig(raw)
	return err
}

func parseAndValidateConfig(
	raw json.RawMessage,
) (*Config, []netip.Addr, []netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil, nil, errors.New("wireguard config block is required")
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, nil, fmt.Errorf("parse wireguard config: %w", err)
	}

	var errs []error
	if len(cfg.Addresses) == 0 {
		errs = append(errs, errors.New("wireguard.addresses must be non-empty"))
	}
	addrs := make([]netip.Addr, 0, len(cfg.Addresses))
	for _, s := range cfg.Addresses {
		if p, err := netip.ParsePrefix(s); err == nil {
			addrs = append(addrs, p.Addr().Unmap())
		} else if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a.Unmap())
		} else {
			errs = append(errs, fmt.Errorf("wireguard.addresses: invalid address %q", s))
		}
	}

	if cfg.MTU < 0 {
		errs = append(errs, fmt.Errorf("wireguard.mtu must be positive, got %d", cfg.MTU))
	}

	if len(cfg.Peers) == 0 {
		errs = append(errs, errors.New("wireguard.peers must be non-empty"))
	}

	var allPrefixes []netip.Prefix
	for i, peer := range cfg.Peers {
		if _, err := decodeWGKey(peer.PublicKey); err != nil {
			errs = append(errs, fmt.Errorf("wireguard.peers[%d].publicKey: %w", i, err))
		}
		if peer.Endpoint != "" {
			if err := validateEndpointFormat(peer.Endpoint); err != nil {
				errs = append(errs, fmt.Errorf("wireguard.peers[%d].endpoint: %w", i, err))
			}
		}
		if peer.PersistentKeepalive < 0 {
			errs = append(
				errs,
				fmt.Errorf("wireguard.peers[%d].persistentKeepalive must be non-negative", i),
			)
		}
		if len(peer.AllowedIPs) == 0 {
			errs = append(errs, fmt.Errorf("wireguard.peers[%d].allowedIPs must be non-empty", i))
		}
		for _, cidr := range peer.AllowedIPs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				errs = append(
					errs,
					fmt.Errorf("wireguard.peers[%d].allowedIPs: invalid CIDR %q: %w", i, cidr, err),
				)
				continue
			}
			if p.Bits() <= 1 {
				errs = append(
					errs,
					fmt.Errorf(
						"wireguard.peers[%d].allowedIPs: default or split-default route %q is forbidden",
						i,
						cidr,
					),
				)
				continue
			}
			if p.Addr().Is4() && p.Bits() < 8 {
				slog.Warn(
					"wireguard allowedIPs prefix is wider than /8",
					"peer", i,
					"prefix", p.String(),
				)
			}
			allPrefixes = append(allPrefixes, p)
		}
	}

	seenHosts := make(map[string]string, len(cfg.Hosts))
	for host, ipStr := range cfg.Hosts {
		norm := normalizeHost(host)
		if prev, dup := seenHosts[norm]; dup {
			errs = append(
				errs,
				fmt.Errorf(
					"wireguard.hosts: duplicate normalized hostname %q (%q and %q)",
					norm,
					prev,
					host,
				),
			)
			continue
		}
		seenHosts[norm] = host
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			errs = append(
				errs,
				fmt.Errorf("wireguard.hosts[%q]: invalid IP %q: %w", host, ipStr, err),
			)
			continue
		}
		addr = addr.Unmap()
		if !prefixContains(allPrefixes, addr) {
			errs = append(
				errs,
				fmt.Errorf(
					"wireguard.hosts[%q]: address %s is outside all peer allowedIPs",
					host,
					addr.String(),
				),
			)
		}
	}

	if err := errors.Join(errs...); err != nil {
		return nil, nil, nil, err
	}
	return &cfg, addrs, allPrefixes, nil
}

func (d *Driver) Up(
	ctx context.Context,
	raw json.RawMessage,
	creds driver.Credentials,
	_ driver.StateStore,
) error {
	cfg, addrs, prefixes, err := parseAndValidateConfig(raw)
	if err != nil {
		return err
	}

	privHex, err := decodeWGKey(strings.TrimSpace(string(creds.Raw)))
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
		pubHex, err := decodeWGKey(peer.PublicKey)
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
			pskHex, err := decodeWGKey(string(pskRaw))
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
		hosts[normalizeHost(k)] = a.Unmap()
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
	addr, ok := d.hosts[normalizeHost(host)]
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
			Online: d.dev != nil && !d.closed,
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

func decodeWGKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte WireGuard key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func validateEndpointFormat(endpoint string) error {
	if strings.ContainsAny(endpoint, " \t\r\n") {
		return fmt.Errorf("endpoint %q must not contain whitespace or control characters", endpoint)
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("endpoint host is empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("endpoint port %q must be between 1 and 65535", portStr)
	}
	return nil
}

func resolveEndpointOnce(ctx context.Context, endpoint string) (string, error) {
	if err := validateEndpointFormat(endpoint); err != nil {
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

func prefixContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
