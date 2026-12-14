package main

import (
	"reflect"
	"slices"
	"testing"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestDisabledConfigurationRequirements(t *testing.T) {
	for _, kube := range []bool{false, true} {
		for typ, optional := range map[reflect.Type][]string{
			reflect.TypeFor[api.UISpec]():         {"port"},
			reflect.TypeFor[api.CrowdSecConfig](): {"lapiURL", "apiKeyRef"},
			reflect.TypeFor[api.ACMEConfig]():     {"hosts"},
		} {
			required, _ := describe(typ, kube)["required"].([]string)
			for _, key := range optional {
				if slices.Contains(required, key) {
					t.Fatalf("kube=%v %s requires %s when disabled", kube, typ, key)
				}
			}
		}
	}
}
