package warden

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/egress"
)

const (
	FinalizerName    = "alcatraz.kclj.io/deregister"
	DefaultCellImage = "ghcr.io/kclejeune/alcatraz-cell:0.1.0"
	NonRootUID       = int64(65532)
)

// RenderConfig controls how warden renders Kubernetes resources for a Cell.
type RenderConfig struct {
	CellImage string
	Namespace string
	ExpiresAt *time.Time
}

// ReconcilePlan contains the deterministic set of Kubernetes manifests for a Cell.
type ReconcilePlan struct {
	ConfigMap      map[string]any
	ServiceAccount map[string]any
	Deployment     map[string]any
	Service        map[string]any
	NetworkPolicy  map[string]any
	DeregisterJob  map[string]any // non-nil only during persistent cell teardown
}

// BuildPlan generates hardened Kubernetes resources for a Cell following the Alcatraz isolation
// model.
func BuildPlan(cell *v1alpha1.Cell, cfg RenderConfig) (*ReconcilePlan, error) {
	if err := cell.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cell: %w", err)
	}
	if cell.Spec.Isolation != "" && cell.Spec.Isolation != "default" {
		return nil, fmt.Errorf(
			"warden rejects non-userspace isolation %q in MVP",
			cell.Spec.Isolation,
		)
	}

	ns := cfg.Namespace
	if ns == "" {
		ns = cell.Metadata.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	image := cfg.CellImage
	if image == "" {
		image = DefaultCellImage
	}

	labels := map[string]string{
		"app.kubernetes.io/name":       "alcatraz-cell",
		"app.kubernetes.io/instance":   cell.Metadata.Name,
		"app.kubernetes.io/managed-by": "warden",
	}

	replicas := 1
	if !cell.Spec.IsEnabled() {
		replicas = 0
	}
	if cfg.ExpiresAt != nil && !time.Now().UTC().Before(*cfg.ExpiresAt) {
		replicas = 0
	}

	args := []string{
		"--config", "/etc/alcatraz/cell.yaml",
		"--state-dir", "/var/lib/alcatraz",
		"--secrets-dir", "/run/secrets",
	}
	if cfg.ExpiresAt != nil {
		args = append(args, "--expires-at", cfg.ExpiresAt.UTC().Format(time.RFC3339))
	}

	var containerPorts []map[string]any
	var servicePorts []map[string]any
	var ingressRules []map[string]any
	type portKey struct {
		port  int
		proto string
	}
	seenPorts := make(map[portKey]struct{})

	for _, r := range cell.Spec.Routes {
		if !r.IsEnabled() {
			continue
		}
		eff := r.EffectiveSources(cell.Spec.Sources)
		addPort := func(proto, _ string) {
			pk := portKey{port: r.Listen.Port, proto: proto}
			if _, dup := seenPorts[pk]; !dup {
				seenPorts[pk] = struct{}{}
				pName := fmt.Sprintf("%s-%d", strings.ToLower(proto), r.Listen.Port)
				containerPorts = append(containerPorts, map[string]any{
					"name":          pName,
					"containerPort": r.Listen.Port,
					"protocol":      proto,
				})
				servicePorts = append(servicePorts, map[string]any{
					"name":       pName,
					"port":       r.Listen.Port,
					"targetPort": r.Listen.Port,
					"protocol":   proto,
				})
			}
			ingressRules = append(
				ingressRules,
				buildIngressRuleProto(r.Listen.Port, proto, eff.CIDRs),
			)
		}
		switch {
		case r.Listen.Protocol == v1alpha1.ProtocolUDP:
			addPort("UDP", "")
		case r.Listen.Protocol == v1alpha1.ProtocolHTTPS && r.Listen.HTTP3:
			addPort("TCP", "")
			addPort("UDP", "-h3")
		default:
			addPort("TCP", "")
		}
	}

	var readinessProbe map[string]any
	var livenessProbe map[string]any
	if cell.Spec.Health != nil {
		containerPorts = append(containerPorts, map[string]any{
			"name":          "health",
			"containerPort": cell.Spec.Health.Port,
			"protocol":      "TCP",
		})
		ingressRules = append(
			ingressRules,
			buildIngressRule(cell.Spec.Health.Port, cell.Spec.Health.Sources.CIDRs),
		)
		readinessProbe = map[string]any{
			"httpGet": map[string]any{"path": "/readyz", "port": cell.Spec.Health.Port},
		}
		livenessProbe = map[string]any{
			"httpGet": map[string]any{"path": "/healthz", "port": cell.Spec.Health.Port},
		}
	}
	if cell.Spec.Metrics != nil {
		containerPorts = append(containerPorts, map[string]any{
			"name":          "metrics",
			"containerPort": cell.Spec.Metrics.Port,
			"protocol":      "TCP",
		})
		ingressRules = append(
			ingressRules,
			buildIngressRule(cell.Spec.Metrics.Port, cell.Spec.Metrics.Sources.CIDRs),
		)
	}
	if cell.Spec.UI != nil && cell.Spec.UI.Mode != "" && cell.Spec.UI.Mode != v1alpha1.UIModeOff {
		containerPorts = append(containerPorts, map[string]any{
			"name":          "admin-ui",
			"containerPort": cell.Spec.UI.Port,
			"protocol":      "TCP",
		})
		servicePorts = append(servicePorts, map[string]any{
			"name":       "admin-ui",
			"port":       cell.Spec.UI.Port,
			"targetPort": cell.Spec.UI.Port,
			"protocol":   "TCP",
		})
		if cell.Spec.UI.Sources != nil {
			ingressRules = append(
				ingressRules,
				buildIngressRule(cell.Spec.UI.Port, cell.Spec.UI.Sources.CIDRs),
			)
		}
	}

	saName := "alcatraz-" + cell.Metadata.Name
	runtimeCell := *cell
	runtimeCell.Status = v1alpha1.CellStatus{}
	cellYAML, err := yaml.Marshal(&runtimeCell)
	if err != nil {
		return nil, fmt.Errorf("marshal cell config: %w", err)
	}
	specSum := sha256.Sum256(cellYAML)
	specHash := hex.EncodeToString(specSum[:16])

	configMap := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      saName + "-config",
			"namespace": ns,
			"labels":    labels,
		},
		"data": map[string]any{"cell.yaml": string(cellYAML)},
	}

	sa := map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata": map[string]any{
			"name":      saName,
			"namespace": ns,
			"labels":    labels,
		},
		"automountServiceAccountToken": false,
	}

	container := map[string]any{
		"name":  "cell",
		"image": image,
		"args":  args,
		"ports": containerPorts,
		"securityContext": map[string]any{
			"runAsNonRoot":             true,
			"runAsUser":                NonRootUID,
			"runAsGroup":               NonRootUID,
			"readOnlyRootFilesystem":   true,
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
			"seccompProfile":           map[string]any{"type": "RuntimeDefault"},
		},
		"volumeMounts": []map[string]any{
			{"name": "config", "mountPath": "/etc/alcatraz", "readOnly": true},
			{"name": "state", "mountPath": "/var/lib/alcatraz"},
			{"name": "tmp", "mountPath": "/tmp"},
			{"name": "credentials", "mountPath": "/run/secrets", "readOnly": true},
		},
	}
	if readinessProbe != nil {
		container["readinessProbe"] = readinessProbe
		container["livenessProbe"] = livenessProbe
	}

	deployment := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": saName, "namespace": ns, "labels": labels},
		"spec": map[string]any{
			"replicas": replicas,
			"strategy": map[string]any{"type": "Recreate"},
			"selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": labels,
					"annotations": map[string]string{
						"alcatraz.kclj.io/spec-hash": specHash,
					},
				},
				"spec": map[string]any{
					"serviceAccountName":           saName,
					"automountServiceAccountToken": false,
					"containers":                   []map[string]any{container},
					"volumes":                      buildCellVolumes(cell, saName),
				},
			},
		},
	}

	var service map[string]any
	if len(servicePorts) > 0 {
		svcType := "ClusterIP"
		etp := ""
		var svcAnnotations map[string]string
		if cell.Spec.Exposure != nil {
			if cell.Spec.Exposure.ServiceType != "" {
				svcType = cell.Spec.Exposure.ServiceType
			}
			etp = cell.Spec.Exposure.ExternalTrafficPolicy
			svcAnnotations = cell.Spec.Exposure.Annotations
		}
		svcSpec := map[string]any{
			"type":     svcType,
			"selector": labels,
			"ports":    servicePorts,
		}
		if etp != "" && (svcType == "LoadBalancer" || svcType == "NodePort") {
			svcSpec["externalTrafficPolicy"] = etp
		}
		svcMeta := map[string]any{"name": saName, "namespace": ns, "labels": labels}
		if len(svcAnnotations) > 0 {
			svcMeta["annotations"] = svcAnnotations
		}
		service = map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata":   svcMeta,
			"spec":       svcSpec,
		}
	}

	netpol := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      saName + "-isolation",
			"namespace": ns,
			"labels":    labels,
		},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": labels},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     ingressRules,
			"egress": []map[string]any{
				// Allow cluster DNS (UDP/TCP 53) strictly to kube-system DNS pods.
				{
					"to": []map[string]any{
						{
							"namespaceSelector": map[string]any{
								"matchLabels": map[string]string{
									"kubernetes.io/metadata.name": "kube-system",
								},
							},
						},
					},
					"ports": []map[string]any{
						{"protocol": "UDP", "port": 53},
						{"protocol": "TCP", "port": 53},
					},
				},
				// Allow public internet only; explicitly except all private, CGNAT, and metadata
				// ranges.
				{
					"to": []map[string]any{
						{
							"ipBlock": map[string]any{
								"cidr":   "0.0.0.0/0",
								"except": filterIPv4(egress.DeniedPrefixes),
							},
						},
						{
							"ipBlock": map[string]any{
								"cidr":   "::/0",
								"except": filterIPv6(egress.DeniedPrefixes),
							},
						},
					},
				},
			},
		},
	}

	return &ReconcilePlan{
		ConfigMap:      configMap,
		ServiceAccount: sa,
		Deployment:     deployment,
		Service:        service,
		NetworkPolicy:  netpol,
	}, nil
}

// BuildDeregisterJob constructs the one-shot Job run by the finalizer when tearing down a
// persistent Cell.
func BuildDeregisterJob(cell *v1alpha1.Cell, cfg RenderConfig) map[string]any {
	ns := cfg.Namespace
	if ns == "" {
		ns = cell.Metadata.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	image := cfg.CellImage
	if image == "" {
		image = DefaultCellImage
	}
	saName := "alcatraz-" + cell.Metadata.Name
	jobLabels := map[string]string{
		"app.kubernetes.io/name":       "alcatraz-cell",
		"app.kubernetes.io/instance":   cell.Metadata.Name,
		"app.kubernetes.io/managed-by": "warden",
	}
	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata": map[string]any{
			"name":      saName + "-deregister",
			"namespace": ns,
			"labels":    jobLabels,
		},
		"spec": map[string]any{
			"backoffLimit":          1,
			"activeDeadlineSeconds": int64(300),
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": jobLabels,
				},
				"spec": map[string]any{
					"restartPolicy":                "Never",
					"serviceAccountName":           saName,
					"automountServiceAccountToken": false,
					"containers": []map[string]any{
						{
							"name":  "deregister",
							"image": image,
							"args": []string{
								"deregister",
								"--config", "/etc/alcatraz/cell.yaml",
								"--state-dir", "/var/lib/alcatraz",
								"--secrets-dir", "/run/secrets",
							},
							"securityContext": map[string]any{
								"runAsNonRoot":             true,
								"runAsUser":                NonRootUID,
								"runAsGroup":               NonRootUID,
								"readOnlyRootFilesystem":   true,
								"allowPrivilegeEscalation": false,
								"capabilities":             map[string]any{"drop": []string{"ALL"}},
								"seccompProfile": map[string]any{
									"type": "RuntimeDefault",
								},
							},
							"volumeMounts": []map[string]any{
								{"name": "config", "mountPath": "/etc/alcatraz", "readOnly": true},
								{"name": "state", "mountPath": "/var/lib/alcatraz"},
								{"name": "tmp", "mountPath": "/tmp"},
								{
									"name":      "credentials",
									"mountPath": "/run/secrets",
									"readOnly":  true,
								},
							},
						},
					},
					"volumes": buildCellVolumes(cell, saName),
				},
			},
		},
	}
}

func buildCellVolumes(cell *v1alpha1.Cell, saName string) []map[string]any {
	stateVol := map[string]any{"name": "state", "emptyDir": map[string]any{}}
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecyclePersistent {
		stateVol = map[string]any{
			"name": "state",
			"persistentVolumeClaim": map[string]any{
				"claimName": saName + "-state",
			},
		}
	}

	sources := collectProjectedSecrets(cell)
	return []map[string]any{
		{"name": "config", "configMap": map[string]any{"name": saName + "-config"}},
		stateVol,
		{"name": "tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
		{
			"name": "credentials",
			"projected": map[string]any{
				"sources": sources,
			},
		},
	}
}

func collectProjectedSecrets(cell *v1alpha1.Cell) []map[string]any {
	var refs []v1alpha1.SecretRef
	if cell.Spec.Overlay.CredentialsRef != nil {
		refs = append(refs, *cell.Spec.Overlay.CredentialsRef)
	}
	if cell.Spec.Overlay.Driver == "wireguard" && len(cell.Spec.Overlay.WireGuard) > 0 {
		var wgCfg struct {
			Peers []struct {
				PresharedKeyRef *v1alpha1.SecretRef `json:"presharedKeyRef"`
			} `json:"peers"`
		}
		if err := json.Unmarshal(cell.Spec.Overlay.WireGuard, &wgCfg); err == nil {
			for _, p := range wgCfg.Peers {
				if p.PresharedKeyRef != nil {
					refs = append(refs, *p.PresharedKeyRef)
				}
			}
		}
	}
	if cell.Spec.Telemetry != nil && cell.Spec.Telemetry.OTLP != nil {
		if cell.Spec.Telemetry.OTLP.CARef != nil {
			refs = append(refs, *cell.Spec.Telemetry.OTLP.CARef)
		}
		if cell.Spec.Telemetry.OTLP.HeadersRef != nil {
			refs = append(refs, *cell.Spec.Telemetry.OTLP.HeadersRef)
		}
	}
	collectInboundAuthSecrets := func(in *v1alpha1.InboundAuthSpec) {
		if in == nil {
			return
		}
		if in.Token != nil {
			for _, tok := range in.Token.Tokens {
				refs = append(refs, tok.SecretRef)
			}
		}
		if in.TrustedHeader != nil && in.TrustedHeader.From != nil &&
			in.TrustedHeader.From.MTLS != nil {
			refs = append(refs, in.TrustedHeader.From.MTLS.CARef)
		}
		if in.JWT != nil && in.JWT.JWKS.SecretRef != nil {
			refs = append(refs, *in.JWT.JWKS.SecretRef)
		}
		if in.MTLS != nil {
			refs = append(refs, in.MTLS.CARef)
		}
		if in.OIDC != nil {
			refs = append(refs, in.OIDC.ClientSecretRef, in.OIDC.CookieSecretRef)
		}
		if in.Password != nil {
			refs = append(refs, in.Password.SecretRef, in.Password.CookieSecretRef)
		}
		if in.Basic != nil {
			for _, u := range in.Basic.Users {
				refs = append(refs, u.PasswordRef)
			}
		}
	}
	if cell.Spec.Sources != nil && cell.Spec.Sources.CrowdSec != nil &&
		cell.Spec.Sources.CrowdSec.Enabled {
		refs = append(refs, cell.Spec.Sources.CrowdSec.APIKeyRef)
	}
	if cell.Spec.UI != nil && cell.Spec.UI.Mode != "" && cell.Spec.UI.Mode != v1alpha1.UIModeOff {
		if cell.Spec.UI.Sources != nil && cell.Spec.UI.Sources.CrowdSec != nil &&
			cell.Spec.UI.Sources.CrowdSec.Enabled {
			refs = append(refs, cell.Spec.UI.Sources.CrowdSec.APIKeyRef)
		}
		if cell.Spec.UI.TLS != nil {
			refs = append(refs, cell.Spec.UI.TLS.CertRef, cell.Spec.UI.TLS.KeyRef)
		}
		collectInboundAuthSecrets(cell.Spec.UI.Auth)
	}
	for _, r := range cell.Spec.Routes {
		if r.Listen.TLS != nil {
			refs = append(refs, r.Listen.TLS.CertRef, r.Listen.TLS.KeyRef)
		}
		if r.Upstream.TLS != nil && r.Upstream.TLS.CARef != nil {
			refs = append(refs, *r.Upstream.TLS.CARef)
		}
		collectInboundAuthSecrets(&r.Auth.Inbound)
		if r.Sources != nil && r.Sources.CrowdSec != nil && r.Sources.CrowdSec.Enabled {
			refs = append(refs, r.Sources.CrowdSec.APIKeyRef)
		}
		if r.Auth.Upstream != nil {
			if r.Auth.Upstream.InjectHeader != nil {
				refs = append(refs, r.Auth.Upstream.InjectHeader.SecretRef)
			}
			if r.Auth.Upstream.MTLS != nil {
				refs = append(refs, r.Auth.Upstream.MTLS.CertRef, r.Auth.Upstream.MTLS.KeyRef)
			}
		}
	}

	seen := make(map[string]struct{}, len(refs))
	var sources []map[string]any
	for _, ref := range refs {
		if ref.Name == "" {
			continue
		}
		path := ref.Name
		key := ref.Key
		if key != "" {
			path = ref.Name + "/" + key
		} else {
			key = ref.Name
		}
		dedup := ref.Name + ":" + key + ":" + path
		if _, ok := seen[dedup]; ok {
			continue
		}
		seen[dedup] = struct{}{}
		sources = append(sources, map[string]any{
			"secret": map[string]any{
				"name": ref.Name,
				"items": []map[string]any{
					{"key": key, "path": path},
				},
			},
		})
	}
	return sources
}

func buildIngressRule(port int, cidrs []string) map[string]any {
	return buildIngressRuleProto(port, "TCP", cidrs)
}

func buildIngressRuleProto(port int, proto string, cidrs []string) map[string]any {
	from := make([]map[string]any, 0, len(cidrs))
	for _, c := range cidrs {
		from = append(from, map[string]any{
			"ipBlock": map[string]any{"cidr": c},
		})
	}
	return map[string]any{
		"from": from,
		"ports": []map[string]any{
			{"protocol": proto, "port": port},
		},
	}
}

func filterIPv4(prefixes []string) []string {
	var out []string
	for _, p := range prefixes {
		if !strings.Contains(p, ":") {
			out = append(out, p)
		}
	}
	return out
}

func filterIPv6(prefixes []string) []string {
	var out []string
	for _, p := range prefixes {
		if strings.Contains(p, ":") {
			out = append(out, p)
		}
	}
	return out
}
