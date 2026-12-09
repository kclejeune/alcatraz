package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	nbembed "github.com/netbirdio/netbird/client/embed"

	"github.com/kclejeune/alcatraz/internal/driver"
)

const driverName = "netbird"

var netbirdPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
}

func init() {
	driver.Register(driverName, func() driver.Driver {
		return New()
	})
}

// Config holds the netbird driver-specific configuration block.
type Config struct {
	ManagementURL string            `json:"managementURL,omitempty"`
	DeviceName    string            `json:"deviceName,omitempty"`
	Hosts         map[string]string `json:"hosts,omitempty"`
}

// Driver implements driver.Driver using NetBird's embedded userspace netstack client
// with BlockInbound enabled so no overlay peer can initiate connections to the cell.
type Driver struct {
	mu     sync.Mutex
	client *nbembed.Client
	hosts  map[string]netip.Addr
	name   string
	closed bool
}

// New constructs a new NetBird driver instance.
func New() *Driver {
	return &Driver{}
}

func (d *Driver) Name() string        { return driverName }
func (d *Driver) Class() driver.Class { return driver.Userspace }
func (d *Driver) Capabilities() driver.Caps {
	return driver.Caps{
		Ephemeral:  true,
		Deregister: false, // NetBird ephemeral cleanup removes the peer when offline
		ControlURL: true,
	}
}

func parseConfig(raw json.RawMessage) (*Config, error) {
	var cfg Config
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse netbird config: %w", err)
		}
	}
	return &cfg, nil
}

func (d *Driver) Validate(raw json.RawMessage) error {
	cfg, err := parseConfig(raw)
	if err != nil {
		return err
	}
	for host, ipStr := range cfg.Hosts {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return fmt.Errorf("netbird.hosts[%q]: invalid IP %q: %w", host, ipStr, err)
		}
		if !netbirdPrefixes[0].Contains(addr.Unmap()) {
			return fmt.Errorf(
				"netbird.hosts[%q]: address %s is outside NetBird overlay prefix %s",
				host,
				addr.String(),
				netbirdPrefixes[0].String(),
			)
		}
	}
	return nil
}

func (d *Driver) Up(
	ctx context.Context,
	raw json.RawMessage,
	creds driver.Credentials,
	state driver.StateStore,
) error {
	cfg, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if err := d.Validate(raw); err != nil {
		return err
	}

	setupKey := strings.TrimSpace(string(creds.Raw))
	if setupKey == "" {
		return errors.New("netbird setup key is required")
	}

	deviceName := cfg.DeviceName
	if deviceName == "" {
		deviceName = "alcatraz-cell"
	}

	opts := nbembed.Options{
		DeviceName:          deviceName,
		SetupKey:            setupKey,
		ManagementURL:       cfg.ManagementURL,
		BlockInbound:        true,
		BlockLANAccess:      true,
		DisableClientRoutes: true,
	}
	if !creds.Ephemeral {
		if dirStore, ok := state.(interface{ Dir() string }); ok && dirStore.Dir() != "" {
			opts.StatePath = filepath.Join(dirStore.Dir(), "netbird-state.json")
			opts.ConfigPath = filepath.Join(dirStore.Dir(), "netbird-config.json")
		}
	}

	cli, err := nbembed.New(opts)
	if err != nil {
		return fmt.Errorf("create netbird embedded client: %w", err)
	}
	if err := cli.Start(ctx); err != nil {
		_ = cli.Stop(context.Background())
		return fmt.Errorf("start netbird embedded client: %w", err)
	}

	hosts := make(map[string]netip.Addr, len(cfg.Hosts))
	for k, v := range cfg.Hosts {
		a, _ := netip.ParseAddr(v)
		hosts[normalizeHost(k)] = a.Unmap()
	}

	d.mu.Lock()
	d.client = cli
	d.hosts = hosts
	d.name = deviceName
	d.closed = false
	d.mu.Unlock()
	return nil
}

func (d *Driver) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	cli := d.client
	d.mu.Unlock()
	if cli == nil {
		return nil, errors.New("netbird driver is not up")
	}
	return cli.Dial(ctx, network, addr)
}

func (d *Driver) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	addr, ok := d.hosts[normalizeHost(host)]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("host %q not found in netbird overlay hosts", host)
	}
	return []netip.Addr{addr}, nil
}

func (d *Driver) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(netbirdPrefixes))
	copy(out, netbirdPrefixes)
	return out
}

func (d *Driver) Status() driver.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client == nil || d.closed {
		return driver.Status{Up: false}
	}
	return driver.Status{
		Up:       true,
		NodeName: d.name,
	}
}

func (d *Driver) Close(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.client == nil {
		return nil
	}
	d.closed = true
	err := d.client.Stop(ctx)
	d.client = nil
	return err
}

func (d *Driver) Deregister(_ context.Context) error {
	return nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
