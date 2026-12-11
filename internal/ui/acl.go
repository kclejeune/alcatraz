package ui

import (
	"path"
	"slices"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
)

// ACLEvaluator enforces user/group ACL rules intersected with the hard spec.ui.mode
// ceiling. When rules is empty, all actions permitted by ceiling are allowed.
type ACLEvaluator struct {
	ceiling v1alpha1.UIMode
	rules   []v1alpha1.UIACLRule
}

// NewACLEvaluator constructs an ACLEvaluator for the given ceiling and declarative ACL rules.
func NewACLEvaluator(ceiling v1alpha1.UIMode, rules []v1alpha1.UIACLRule) *ACLEvaluator {
	return &ACLEvaluator{
		ceiling: ceiling,
		rules:   rules,
	}
}

// Enabled reports whether explicit user/group ACL rules are configured.
func (e *ACLEvaluator) Enabled() bool {
	return len(e.rules) > 0
}

// CanViewProvider reports whether p has any rule permitting access to the given overlay provider.
func (e *ACLEvaluator) CanViewProvider(p auth.Principal, provider string) bool {
	if !e.ceilingAllows(v1alpha1.UIActionView) {
		return false
	}
	if !e.Enabled() {
		return true
	}
	for _, rule := range e.rules {
		if matchSubject(rule.Subjects, p) && matchProvider(rule.Providers, provider) {
			return true
		}
	}
	return false
}

// CanAction reports whether p is permitted to perform action on (provider, routeName), subject to
// both the hard spec.ui.mode ceiling and any configured ACL rules.
func (e *ACLEvaluator) CanAction(
	p auth.Principal,
	provider, routeName string,
	action v1alpha1.UIAction,
) bool {
	if !e.ceilingAllows(action) {
		return false
	}
	if !e.Enabled() {
		return true
	}
	for _, rule := range e.rules {
		if !matchSubject(rule.Subjects, p) {
			continue
		}
		if !matchProvider(rule.Providers, provider) {
			continue
		}
		if action == v1alpha1.UIActionReload {
			if !hasGlobalRoutePattern(rule.Routes) {
				continue
			}
		} else if !matchRoute(rule.Routes, routeName) {
			continue
		}
		if ruleGrantsAction(rule.Actions, action) {
			return true
		}
	}
	return false
}

// CanCreateAnyRoute reports whether p has edit permission on at least one route pattern for the
// given provider (used to show/hide the Add Route control in the UI).
func (e *ACLEvaluator) CanCreateAnyRoute(p auth.Principal, provider string) bool {
	if !e.ceilingAllows(v1alpha1.UIActionEdit) {
		return false
	}
	if !e.Enabled() {
		return true
	}
	for _, rule := range e.rules {
		if matchSubject(rule.Subjects, p) &&
			matchProvider(rule.Providers, provider) &&
			ruleGrantsAction(rule.Actions, v1alpha1.UIActionEdit) {
			return true
		}
	}
	return false
}

// CanReload reports whether p is permitted to trigger TLS reloads for the given provider.
func (e *ACLEvaluator) CanReload(p auth.Principal, provider string) bool {
	return e.CanAction(p, provider, "", v1alpha1.UIActionReload)
}

func (e *ACLEvaluator) ceilingAllows(action v1alpha1.UIAction) bool {
	rank := ModeRank(e.ceiling)
	if rank == 0 {
		return false
	}
	switch action {
	case v1alpha1.UIActionView:
		return rank >= 1
	case v1alpha1.UIActionToggle:
		return rank >= ModeRank(v1alpha1.UIModeToggle)
	case v1alpha1.UIActionEdit, v1alpha1.UIActionDelete:
		return rank >= ModeRank(v1alpha1.UIModeRoutes)
	case v1alpha1.UIActionReload:
		return rank >= ModeRank(v1alpha1.UIModeNetworks)
	case v1alpha1.UIActionAdmin:
		return rank >= ModeRank(v1alpha1.UIModeAdmin)
	default:
		return false
	}
}

func matchSubject(subj v1alpha1.UIACLSubject, p auth.Principal) bool {
	user := strings.ToLower(strings.TrimSpace(p.User))
	if user == "" && len(p.Groups) == 0 {
		return false
	}
	for _, u := range subj.Users {
		u = strings.ToLower(strings.TrimSpace(u))
		if u == "*" || (user != "" && u == user) {
			return true
		}
	}
	for _, g := range subj.Groups {
		g = strings.TrimSpace(g)
		if g == "*" || slices.Contains(p.Groups, g) {
			return true
		}
	}
	return false
}

func hasGlobalRoutePattern(patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool {
		return strings.TrimSpace(pat) == "*"
	})
}

func matchProvider(providers []string, provider string) bool {
	if len(providers) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(provider))
	for _, p := range providers {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "*" || (target != "" && p == target) {
			return true
		}
	}
	return false
}

func matchRoute(patterns []string, routeName string) bool {
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "*" || pat == routeName {
			return true
		}
		if matched, err := path.Match(pat, routeName); err == nil && matched {
			return true
		}
	}
	return false
}

func ruleGrantsAction(actions []v1alpha1.UIAction, want v1alpha1.UIAction) bool {
	for _, act := range actions {
		if act == v1alpha1.UIActionAdmin || act == want {
			return true
		}
		// Any mutating route action implies visibility of that route.
		if want == v1alpha1.UIActionView &&
			(act == v1alpha1.UIActionToggle ||
				act == v1alpha1.UIActionEdit ||
				act == v1alpha1.UIActionDelete) {
			return true
		}
	}
	return false
}
