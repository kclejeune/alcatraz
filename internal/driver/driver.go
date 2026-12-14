package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Class categorizes the isolation mechanism required by a driver.
type Class int

const (
	Userspace Class = iota
	Kernel          // reserved; rejected in the MVP
)

func (c Class) String() string {
	switch c {
	case Userspace:
		return "userspace"
	case Kernel:
		return "kernel"
	default:
		return fmt.Sprintf("unknown(%d)", int(c))
	}
}

// Caps declares optional lifecycle and control-plane capabilities of a driver.
type Caps struct {
	Ephemeral  bool // overlay removes the peer when it goes offline
	Deregister bool // Deregister() can remove the peer immediately
	ControlURL bool
}

// Status reports live driver health and overlay metadata.
type Status struct {
	Up            bool
	NodeName      string
	OverlayAddrs  []netip.Addr
	PeerCount     int
	LastHandshake time.Time
	KeyExpiry     time.Time
}

// Credentials carries the resolved primary credential and lifecycle hint for an overlay driver.
type Credentials struct {
	Raw           []byte
	Ephemeral     bool
	AllowInbound  bool // only true for spec.role == "overlay-listener" cells
	ResolveSecret func(name, key string) ([]byte, error)
}

// PeerIdentity holds verified overlay peer metadata returned by OverlayListener.WhoIs.
type PeerIdentity struct {
	User     string
	NodeName string
	Tags     []string
	Addr     netip.Addr
}

// OverlayListener is an optional interface implemented by drivers that support
// spec.role == "overlay-listener" cells joining a trusted overlay to accept connections.
type OverlayListener interface {
	Listen(network, addr string) (net.Listener, error)
	WhoIs(ctx context.Context, remoteAddr string) (*PeerIdentity, error)
}

// PeerInfo describes a peer or static host reachable over the overlay network.
type PeerInfo struct {
	Name   string   `json:"name"`
	Target string   `json:"target,omitempty"`
	IPs    []string `json:"ips"`
	Tags   []string `json:"tags,omitempty"`
	Static bool     `json:"static,omitempty"`
	Online bool     `json:"online"`
}

// PeerLister is an optional interface implemented by drivers that can enumerate known overlay
// peers or static hosts for Admin UI target discovery.
type PeerLister interface {
	Peers(ctx context.Context) ([]PeerInfo, error)
}

// ErrStateNotFound is returned by StateStore.Get when a key does not exist.
var ErrStateNotFound = errors.New("state key not found")

// StateStore persists overlay node state across restarts for persistent cells.
type StateStore interface {
	Get(key string) ([]byte, error)
	Set(key string, val []byte) error
	Delete(key string) error
}

// Driver is the uniform interface implemented by every userspace overlay driver.
type Driver interface {
	Name() string
	Class() Class
	Capabilities() Caps
	Validate(cfg json.RawMessage) error
	Up(ctx context.Context, cfg json.RawMessage, creds Credentials, state StateStore) error
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	Prefixes() []netip.Prefix
	Status() Status
	Close(ctx context.Context) error
	Deregister(ctx context.Context) error
}

// Factory constructs a fresh Driver instance.
type Factory func() Driver

var (
	regMu    sync.RWMutex
	registry = make(map[string]Factory)
)

// Register registers a driver factory by name (typically called from init()).
func Register(name string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, exists := registry[name]; exists {
		panic(fmt.Sprintf("driver %q already registered", name))
	}
	registry[name] = f
}

// New constructs a registered driver by name.
func New(name string) (Driver, error) {
	regMu.RLock()
	f, ok := registry[name]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown overlay driver %q", name)
	}
	return f(), nil
}

// Registered returns the sorted list of registered driver names.
func Registered() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
