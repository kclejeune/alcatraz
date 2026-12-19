package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/httpserver"
	"github.com/kclejeune/alcatraz/internal/source"
)

// RouteStats holds live traffic counters for a single route.
type RouteStats struct {
	TotalConns int64 `json:"totalConns"`
	BytesIn    int64 `json:"bytesIn"`
	BytesOut   int64 `json:"bytesOut"`
	Errors     int64 `json:"errors"`
}

// Collector holds Alcatraz Prometheus metrics on a dedicated registry.
type Collector struct {
	registry  *prometheus.Registry
	conns     *prometheus.CounterVec
	bytes     *prometheus.CounterVec
	reachable *prometheus.GaugeVec

	statsMu    sync.RWMutex
	routeStats map[string]*RouteStats
}

// NewCollector creates a Collector and registers route and driver metrics.
func NewCollector(cellName string, drv driver.Driver) *Collector {
	reg := prometheus.NewRegistry()
	conns := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alcatraz_route_connections_total",
		Help: "Total connections/requests handled per route.",
	}, []string{"cell", "route", "protocol", "status"})

	bytesCounter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alcatraz_route_bytes_total",
		Help: "Total bytes transferred per route and direction (in/out).",
	}, []string{"cell", "route", "direction"})

	reachable := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "alcatraz_route_upstream_reachable",
		Help: "1 if the route's latest upstream reachability probe succeeded, 0 otherwise.",
	}, []string{"cell", "route"})

	reg.MustRegister(conns, bytesCounter, reachable)
	if drv != nil {
		reg.MustRegister(&driverCollector{
			cellName: cellName,
			drv:      drv,
			upDesc: prometheus.NewDesc(
				"alcatraz_driver_up",
				"1 if the overlay driver is currently up, 0 otherwise.",
				[]string{"cell", "driver"}, nil,
			),
			peersDesc: prometheus.NewDesc(
				"alcatraz_driver_peers",
				"Current number of overlay peers visible to the cell.",
				[]string{"cell", "driver"}, nil,
			),
			handshakeDesc: prometheus.NewDesc(
				"alcatraz_driver_last_handshake_timestamp_seconds",
				"Unix timestamp of the most recent overlay handshake (0 if unavailable).",
				[]string{"cell", "driver"}, nil,
			),
			expiryDesc: prometheus.NewDesc(
				"alcatraz_driver_key_expiry_timestamp_seconds",
				"Unix timestamp of overlay node key expiry (0 if non-expiring).",
				[]string{"cell", "driver"}, nil,
			),
		})
	}
	return &Collector{
		registry:   reg,
		conns:      conns,
		bytes:      bytesCounter,
		reachable:  reachable,
		routeStats: make(map[string]*RouteStats),
	}
}

// SetUpstreamReachable updates the per-route upstream reachability gauge (1 = up, 0 = down).
func (c *Collector) SetUpstreamReachable(cell, route string, up bool) {
	if c == nil || c.reachable == nil {
		return
	}
	v := 0.0
	if up {
		v = 1.0
	}
	c.reachable.WithLabelValues(cell, route).Set(v)
}

func (c *Collector) RemoveProbe(cell, route string) {
	if c != nil && c.reachable != nil {
		c.reachable.DeleteLabelValues(cell, route)
	}
}

// RecordConnection increments connection and byte counters for a route.
func (c *Collector) RecordConnection(
	cell, route, protocol, status string,
	bytesIn, bytesOut int64,
) {
	if c == nil {
		return
	}
	c.conns.WithLabelValues(cell, route, protocol, status).Inc()
	if bytesIn > 0 {
		c.bytes.WithLabelValues(cell, route, "in").Add(float64(bytesIn))
	}
	if bytesOut > 0 {
		c.bytes.WithLabelValues(cell, route, "out").Add(float64(bytesOut))
	}
	c.statsMu.Lock()
	st := c.routeStats[route]
	if st == nil {
		st = &RouteStats{}
		c.routeStats[route] = st
	}
	st.TotalConns++
	if bytesIn > 0 {
		st.BytesIn += bytesIn
	}
	if bytesOut > 0 {
		st.BytesOut += bytesOut
	}
	if isErrorStatus(status) {
		st.Errors++
	}
	c.statsMu.Unlock()
}

// RouteStats returns a snapshot of live traffic counters for route.
func (c *Collector) RouteStats(route string) (RouteStats, bool) {
	if c == nil {
		return RouteStats{}, false
	}
	c.statsMu.RLock()
	defer c.statsMu.RUnlock()
	st, ok := c.routeStats[route]
	if !ok {
		return RouteStats{}, false
	}
	return *st, true
}

func isErrorStatus(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" || s == "ok" || s == "200" || s == "eof" || s == "closed" ||
		s == "idle" || s == "shutdown" || s == "canceled" {
		return false
	}
	if code, err := strconv.Atoi(s); err == nil {
		return code >= 400
	}
	return true
}

// Handler returns the HTTP handler serving Prometheus metrics.
func (c *Collector) Handler() http.Handler {
	return promhttp.HandlerFor(c.registry, promhttp.HandlerOpts{})
}

// StartServer starts the dedicated /metrics listener scoped to ep.Sources.
func (c *Collector) StartServer(
	ctx context.Context,
	ep *v1alpha1.EndpointConfig,
	cellBindAddr string,
	logger *slog.Logger,
) (serve func() error, stop func(), err error) {
	addr := net.JoinHostPort(ep.EffectiveAddress(cellBindAddr), strconv.Itoa(ep.Port))
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen metrics %s: %w", addr, err)
	}
	ln, err := source.WrapListener(rawLn, ep.Sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, nil, fmt.Errorf("wrap metrics listener: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", c.Handler())

	srv := httpserver.NewEndpoint(mux)
	if logger != nil {
		logger.Info("metrics listener started", "addr", rawLn.Addr().String())
	}
	return func() error { return srv.Serve(ln) },
		func() {
			sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(sCtx)
		},
		nil
}

type driverCollector struct {
	cellName      string
	drv           driver.Driver
	upDesc        *prometheus.Desc
	peersDesc     *prometheus.Desc
	handshakeDesc *prometheus.Desc
	expiryDesc    *prometheus.Desc
}

func (d *driverCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- d.upDesc
	ch <- d.peersDesc
	ch <- d.handshakeDesc
	ch <- d.expiryDesc
}

func (d *driverCollector) Collect(ch chan<- prometheus.Metric) {
	st := d.drv.Status()
	up := 0.0
	if st.Up {
		up = 1.0
	}
	var handshake, expiry float64
	if !st.LastHandshake.IsZero() {
		handshake = float64(st.LastHandshake.Unix())
	}
	if !st.KeyExpiry.IsZero() {
		expiry = float64(st.KeyExpiry.Unix())
	}
	name := d.drv.Name()
	ch <- prometheus.MustNewConstMetric(d.upDesc, prometheus.GaugeValue, up, d.cellName, name)
	ch <- prometheus.MustNewConstMetric(d.peersDesc, prometheus.GaugeValue, float64(st.PeerCount), d.cellName, name)
	ch <- prometheus.MustNewConstMetric(d.handshakeDesc, prometheus.GaugeValue, handshake, d.cellName, name)
	ch <- prometheus.MustNewConstMetric(d.expiryDesc, prometheus.GaugeValue, expiry, d.cellName, name)
}
