package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"

	config "github.com/kclejeune/alcatraz/api/overlay/tailscale"
	"github.com/kclejeune/alcatraz/internal/driver"
)

const driverName = "tailscale"

var tailscalePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

func init() {
	driver.Register(driverName, func() driver.Driver {
		return New()
	})
}

type Config = config.Config

func (*Driver) Validate(raw json.RawMessage) error { return config.Validate(raw) }

// Driver implements driver.Driver using tailscale.com/tsnet in pure userspace.
type Driver struct {
	mu           sync.Mutex
	srv          *tsnet.Server
	lc           *local.Client
	tempDir      string
	allowInbound bool
	closed       bool
}

// New constructs a new Tailscale driver instance.
func New() *Driver {
	return &Driver{}
}

func (d *Driver) Name() string        { return driverName }
func (d *Driver) Class() driver.Class { return driver.Userspace }
func (d *Driver) Capabilities() driver.Caps {
	return driver.Caps{
		Ephemeral:  true,
		Deregister: true,
		ControlURL: true,
	}
}

func (d *Driver) Up(
	ctx context.Context,
	raw json.RawMessage,
	creds driver.Credentials,
	state driver.StateStore,
) error {
	cfg, err := config.Parse(raw)
	if err != nil {
		return err
	}
	if err := d.Validate(raw); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if state == nil {
		state = driver.NewMemoryStore()
	}

	// tsnet still requires a writable Dir for transient files even when Store is set.
	tmpDir, err := os.MkdirTemp("", "alcatraz-tsnet-*")
	if err != nil {
		return fmt.Errorf("create tsnet temp dir: %w", err)
	}

	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "alcatraz-cell"
	}

	srv := &tsnet.Server{
		Dir:           tmpDir,
		Store:         &ipnStoreAdapter{store: state, allowInbound: creds.AllowInbound},
		Hostname:      hostname,
		AuthKey:       strings.TrimSpace(string(creds.Raw)),
		ControlURL:    cfg.ControlURL,
		Ephemeral:     creds.Ephemeral,
		AdvertiseTags: cfg.Tags,
		Logf:          func(string, ...any) {},
	}

	abort := func(step string, err error) error {
		_ = srv.Close()
		_ = os.RemoveAll(tmpDir)
		return fmt.Errorf("%s: %w", step, err)
	}

	// Start the local backend first so we can apply protective preferences BEFORE the node
	// reaches Running state, in addition to sanitizing any persisted prefs in ipnStoreAdapter.
	if err := srv.Start(); err != nil {
		return abort("tailscale start", err)
	}

	lc, err := srv.LocalClient()
	if err != nil {
		return abort("tailscale local client", err)
	}

	protectivePrefs := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ShieldsUp:              !creds.AllowInbound,
			RouteAll:               false,
			ExitNodeAllowLANAccess: false,
		},
		ShieldsUpSet:              true,
		RouteAllSet:               true,
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		AutoExitNodeSet:           true,
		ExitNodeAllowLANAccessSet: true,
	}
	if _, err := lc.EditPrefs(ctx, protectivePrefs); err != nil {
		return abort("tailscale pre-up edit prefs (ShieldsUp)", err)
	}

	if _, err := srv.Up(ctx); err != nil {
		return abort("tailscale up", err)
	}

	// Re-apply protective preferences after Up in case initial login initialized a fresh profile.
	if _, err := lc.EditPrefs(ctx, protectivePrefs); err != nil {
		return abort("tailscale edit prefs (ShieldsUp)", err)
	}

	d.srv = srv
	d.lc = lc
	d.tempDir = tmpDir
	d.allowInbound = creds.AllowInbound
	d.closed = false
	return nil
}

func (d *Driver) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	srv := d.srv
	d.mu.Unlock()
	if srv == nil {
		return nil, errors.New("tailscale driver is not up")
	}
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf(
			"tailscale netstack dial requires literal ip:port (%q): %w",
			addr,
			err,
		)
	}
	if sys := srv.Sys(); sys != nil {
		if td, ok := sys.Dialer.GetOK(); ok && td != nil {
			switch network {
			case "tcp", "tcp4", "tcp6":
				if td.NetstackDialTCP != nil {
					return td.NetstackDialTCP(ctx, dst)
				}
			case "udp", "udp4", "udp6":
				if td.NetstackDialUDP != nil {
					return td.NetstackDialUDP(ctx, dst)
				}
			default:
				return nil, fmt.Errorf("unsupported tailscale dial network %q", network)
			}
		}
	}
	return nil, errors.New("tailscale netstack dialer unavailable; refusing host fallback")
}

// Listen binds a listener inside the tailnet (only permitted on overlay-listener cells).
func (d *Driver) Listen(network, addr string) (net.Listener, error) {
	d.mu.Lock()
	srv := d.srv
	allow := d.allowInbound
	d.mu.Unlock()
	if srv == nil {
		return nil, errors.New("tailscale driver is not up")
	}
	if !allow {
		return nil, errors.New(
			"tailscale overlay Listen is only permitted on overlay-listener cells",
		)
	}
	return srv.Listen(network, addr)
}

// WhoIs resolves the verified Tailscale peer identity for an accepted overlay connection.
func (d *Driver) WhoIs(ctx context.Context, remoteAddr string) (*driver.PeerIdentity, error) {
	d.mu.Lock()
	lc := d.lc
	d.mu.Unlock()
	if lc == nil {
		return nil, errors.New("tailscale driver is not up")
	}
	res, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("tailscale whois %s: %w", remoteAddr, err)
	}
	id := &driver.PeerIdentity{}
	isTagged := res.Node != nil && len(res.Node.Tags) > 0
	if res.UserProfile != nil && !isTagged {
		id.User = res.UserProfile.LoginName
	}
	if res.Node != nil {
		id.NodeName = strings.TrimSuffix(res.Node.Name, ".")
		if len(res.Node.Tags) > 0 {
			id.Tags = append([]string(nil), res.Node.Tags...)
		}
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			id.Addr = addr
		}
	}
	return id, nil
}

// Resolve looks up host strictly within the tailnet peer map (never via host DNS).
func (d *Driver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	lc := d.lc
	d.mu.Unlock()
	if lc == nil {
		return nil, errors.New("tailscale driver is not up")
	}

	st, err := lc.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("tailscale status for resolve: %w", err)
	}

	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	var (
		exactMatches [][]netip.Addr
		shortMatches [][]netip.Addr
		hostMatches  [][]netip.Addr
	)
	for _, peer := range st.Peer {
		dnsName := strings.ToLower(strings.TrimSuffix(peer.DNSName, "."))
		shortName := strings.ToLower(peer.HostName)
		switch {
		case dnsName != "" && dnsName == target:
			exactMatches = append(exactMatches, peer.TailscaleIPs)
		case dnsName != "" && strings.Split(dnsName, ".")[0] == target:
			shortMatches = append(shortMatches, peer.TailscaleIPs)
		case shortName != "" && shortName == target:
			hostMatches = append(hostMatches, peer.TailscaleIPs)
		}
	}

	pickUnique := func(kind string, matches [][]netip.Addr) ([]netip.Addr, bool, error) {
		if len(matches) == 0 {
			return nil, false, nil
		}
		if len(matches) > 1 {
			return nil, true, fmt.Errorf(
				"ambiguous %s match for %q (%d peers)",
				kind,
				host,
				len(matches),
			)
		}
		return matches[0], true, nil
	}

	if addrs, ok, err := pickUnique("DNSName", exactMatches); ok {
		return addrs, err
	}
	if addrs, ok, err := pickUnique("short DNSName", shortMatches); ok {
		return addrs, err
	}
	if addrs, ok, err := pickUnique("HostName", hostMatches); ok {
		return addrs, err
	}
	return nil, fmt.Errorf("host %q not found in tailnet peers", host)
}

// Peers returns known tailnet peers for Admin UI target discovery.
func (d *Driver) Peers(ctx context.Context) ([]driver.PeerInfo, error) {
	d.mu.Lock()
	lc := d.lc
	d.mu.Unlock()
	if lc == nil {
		return nil, errors.New("tailscale driver is not up")
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("tailscale status for peers: %w", err)
	}
	out := make([]driver.PeerInfo, 0, len(st.Peer))
	for _, peer := range st.Peer {
		name := strings.TrimSuffix(strings.TrimSpace(peer.DNSName), ".")
		if name == "" {
			name = strings.TrimSpace(peer.HostName)
		}
		if name == "" || len(peer.TailscaleIPs) == 0 {
			continue
		}
		ips := make([]string, 0, len(peer.TailscaleIPs))
		for _, ip := range peer.TailscaleIPs {
			ips = append(ips, ip.String())
		}
		var tags []string
		if peer.Tags != nil {
			for i := 0; i < peer.Tags.Len(); i++ {
				tags = append(tags, peer.Tags.At(i))
			}
		}
		out = append(out, driver.PeerInfo{
			Name:   name,
			IPs:    ips,
			Tags:   tags,
			Online: peer.Online,
		})
	}
	return out, nil
}

func (d *Driver) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(tailscalePrefixes))
	copy(out, tailscalePrefixes)
	return out
}

func (d *Driver) Status() driver.Status {
	d.mu.Lock()
	lc := d.lc
	d.mu.Unlock()
	if lc == nil {
		return driver.Status{Up: false}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	st, err := lc.Status(ctx)
	if err != nil {
		return driver.Status{Up: false}
	}

	status := driver.Status{
		Up:        st.BackendState == "Running",
		PeerCount: len(st.Peer),
	}
	if st.Self != nil {
		status.NodeName = strings.TrimSuffix(st.Self.DNSName, ".")
		if status.NodeName == "" {
			status.NodeName = st.Self.HostName
		}
		status.OverlayAddrs = append(status.OverlayAddrs, st.Self.TailscaleIPs...)
		if st.Self.KeyExpiry != nil {
			status.KeyExpiry = *st.Self.KeyExpiry
		}
	}
	return status
}

// Close stops tsnet without logging out, keeping persistent identity and state intact.
func (d *Driver) Close(_ context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.srv == nil {
		return nil
	}
	d.closed = true
	err := d.srv.Close()
	if d.tempDir != "" {
		_ = os.RemoveAll(d.tempDir)
		d.tempDir = ""
	}
	d.srv = nil
	d.lc = nil
	return err
}

// Deregister logs the node out of the tailnet control plane immediately.
func (d *Driver) Deregister(ctx context.Context) error {
	d.mu.Lock()
	lc := d.lc
	d.mu.Unlock()
	if lc == nil {
		return nil
	}
	if err := lc.Logout(ctx); err != nil {
		return fmt.Errorf("tailscale logout: %w", err)
	}
	return nil
}

// ipnStoreAdapter bridges driver.StateStore to tailscale.com/ipn.StateStore and enforces
// protective Tailscale preferences (ShieldsUp, no RouteAll, no exit nodes) on persisted profile
// blobs BEFORE tsnet initializes LocalBackend, closing any startup race window on restart.
type ipnStoreAdapter struct {
	store        driver.StateStore
	allowInbound bool
}

func (a *ipnStoreAdapter) ReadState(id ipn.StateKey) ([]byte, error) {
	data, err := a.store.Get(string(id))
	if errors.Is(err, driver.ErrStateNotFound) {
		return nil, ipn.ErrStateNotExist
	}
	if err != nil {
		return nil, err
	}
	return enforceProtectivePrefsBlob(id, data, a.allowInbound), nil
}

func (a *ipnStoreAdapter) WriteState(id ipn.StateKey, bs []byte) error {
	return a.store.Set(string(id), enforceProtectivePrefsBlob(id, bs, a.allowInbound))
}

func enforceProtectivePrefsBlob(id ipn.StateKey, raw []byte, allowInbound bool) []byte {
	if !strings.HasPrefix(string(id), "profile-") && id != ipn.LegacyGlobalDaemonStateKey {
		return raw
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw
	}
	// Only mutate blobs that look like ipn.Prefs (contain ControlURL, ShieldsUp, or RouteAll).
	_, hasControl := obj["ControlURL"]
	_, hasShields := obj["ShieldsUp"]
	_, hasRouteAll := obj["RouteAll"]
	if !hasControl && !hasShields && !hasRouteAll {
		return raw
	}
	obj["ShieldsUp"] = !allowInbound
	obj["RouteAll"] = false
	obj["ExitNodeID"] = ""
	delete(obj, "ExitNodeIP")
	delete(obj, "AutoExitNode")
	obj["ExitNodeAllowLANAccess"] = false
	delete(obj, "AdvertiseRoutes")
	patched, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return patched
}
