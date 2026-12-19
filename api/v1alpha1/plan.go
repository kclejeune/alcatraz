package v1alpha1

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/kclejeune/alcatraz/api/overlay/wireguard"
)

// RoutePlan is a read-only projection. It retains disabled entries for shared dispatch.
type RoutePlan struct {
	Route            RouteSpec `json:"route"`
	InheritedAddress bool      `json:"inheritedAddress"`
	InheritedCIDRs   bool      `json:"inheritedCidrs"`
	Transports       []string  `json:"transports"`
}

func (c *Cell) DefaultAddress() string {
	if c.Spec.Listen != nil {
		return c.Spec.Listen.Address
	}
	return ""
}

func (c *Cell) PlanRoutes() []RoutePlan {
	plans := make([]RoutePlan, 0, len(c.Spec.Routes))
	for _, r := range c.Spec.Routes {
		p := RoutePlan{
			InheritedAddress: r.Listen.Address == "",
			InheritedCIDRs:   r.Sources == nil || len(r.Sources.CIDRs) == 0,
		}
		r.Listen.Address = r.EffectiveAddress(c.DefaultAddress())
		r.Sources = r.EffectiveSources(c.Spec.Sources)
		if r.Listen.Protocol != ProtocolUDP {
			p.Transports = append(p.Transports, "TCP")
		}
		if r.Listen.Protocol == ProtocolUDP || r.Listen.HTTP3 {
			p.Transports = append(p.Transports, "UDP")
		}
		p.Route = r
		plans = append(plans, p)
	}
	return plans
}

// ListenerGroup preserves declaration order for dispatch, including disabled
// siblings whose matchers must continue to deny traffic on an active listener.
type ListenerGroup struct {
	Address  string
	Port     int
	Protocol Protocol
	Active   bool
	Entries  []RoutePlan
}

func (c *Cell) ListenerGroups() []ListenerGroup {
	type key struct {
		address  string
		port     int
		protocol Protocol
	}
	indices := map[key]int{}
	var groups []ListenerGroup
	for _, p := range c.PlanRoutes() {
		l := p.Route.Listen
		k := key{l.Address, l.Port, l.Protocol}
		i, ok := indices[k]
		if !ok {
			i = len(groups)
			indices[k] = i
			groups = append(
				groups,
				ListenerGroup{Address: l.Address, Port: l.Port, Protocol: l.Protocol},
			)
		}
		g := &groups[i]
		g.Active = g.Active || p.Route.IsEnabled()
		g.Entries = append(g.Entries, p)
	}
	return groups
}

type Reference struct {
	Field  string    `json:"field"`
	Secret SecretRef `json:"secret"`
}

// References walks typed config only. Values are never resolved or embedded.
func (c *Cell) References() []Reference {
	var out []Reference
	var visit func(reflect.Value, string)
	visit = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				visit(v.Elem(), path)
			}
		case reflect.Struct:
			if cs, ok := v.Interface().(CrowdSecConfig); ok && !cs.Enabled {
				return
			}
			if ref, ok := v.Interface().(SecretRef); ok {
				if ref.Name != "" {
					out = append(out, Reference{path, ref})
				}
				return
			}
			for i := 0; i < v.NumField(); i++ {
				f := v.Type().Field(i)
				key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if key != "" && key != "-" {
					visit(v.Field(i), path+"."+key)
				}
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() == reflect.Struct {
				for i := 0; i < v.Len(); i++ {
					visit(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
				}
			}
		case reflect.Map:
			if v.Type().Key().Kind() == reflect.String && v.Type().Elem().Kind() == reflect.Struct {
				keys := make([]string, 0, v.Len())
				for _, k := range v.MapKeys() {
					keys = append(keys, k.String())
				}
				sort.Strings(keys)
				for _, k := range keys {
					visit(v.MapIndex(reflect.ValueOf(k)), fmt.Sprintf("%s[%q]", path, k))
				}
			}
		}
	}
	spec := c.Spec
	if spec.UI != nil && (spec.UI.Mode == UIModeOff || spec.UI.Mode == "") {
		spec.UI = nil
	}
	visit(reflect.ValueOf(spec), "spec")
	if spec.Overlay.Driver == "wireguard" {
		var wg wireguard.Config
		if json.Unmarshal(spec.Overlay.WireGuard, &wg) == nil {
			for i, p := range wg.Peers {
				if p.PresharedKeyRef != nil && strings.TrimSpace(p.PresharedKeyRef.Name) != "" {
					out = append(
						out,
						Reference{
							fmt.Sprintf("spec.overlay.wireguard.peers[%d].presharedKeyRef", i),
							SecretRef(*p.PresharedKeyRef),
						},
					)
				}
			}
		}
	}
	return out
}
