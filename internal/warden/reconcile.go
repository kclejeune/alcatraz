package warden

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	apps "k8s.io/api/apps/v1"
	batch "k8s.io/api/batch/v1"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/egress"
)

const (
	FinalizerName    = "alcatraz.kclj.io/deregister"
	DefaultCellImage = "ghcr.io/kclejeune/alcatraz-cell:v0.1.0"
	NonRootUID       = int64(65532)
)

// RenderConfig controls how warden renders Kubernetes resources for a Cell.
type RenderConfig struct {
	CellImage string
	Namespace string
	Now       time.Time
	ExpiresAt *time.Time
}

// ReconcilePlan contains the deterministic set of Kubernetes manifests for a Cell.
type ReconcilePlan struct {
	ConfigMap      *core.ConfigMap
	ServiceAccount *core.ServiceAccount
	Deployment     *apps.Deployment
	Service        *core.Service
	NetworkPolicy  *networking.NetworkPolicy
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

	ns, image := cfg.resolve(cell)
	labels := cellLabels(cell.Metadata.Name)

	replicas := 1
	if !cell.Spec.IsEnabled() {
		replicas = 0
	}
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecycleEphemeral && cfg.ExpiresAt == nil {
		return nil, fmt.Errorf("ephemeral render requires --expires-at (absolute RFC3339 deadline)")
	}
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecyclePersistent && cfg.ExpiresAt != nil {
		return nil, fmt.Errorf("--expires-at requires ephemeral mode")
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	if cfg.ExpiresAt != nil && !now.Before(*cfg.ExpiresAt) {
		replicas = 0
	}

	args := []string{
		"--config", "/etc/alcatraz/cell.yaml",
		"--state-dir", "/var/lib/alcatraz",
		"--secrets-dir", "/run/secrets",
	}
	if cfg.ExpiresAt != nil {
		args = append(args, "--expires-at", cfg.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}

	var containerPorts []core.ContainerPort
	var servicePorts []core.ServicePort
	var ingressRules []networking.NetworkPolicyIngressRule
	seen := map[string]bool{}
	addPort := func(name string, port int, proto string, cidrs []string, publish bool) {
		if !seen[name] {
			seen[name] = true
			containerPorts = append(
				containerPorts,
				core.ContainerPort{
					Name:          name,
					ContainerPort: int32(port),
					Protocol:      core.Protocol(proto),
				},
			)
			if publish {
				servicePorts = append(
					servicePorts,
					core.ServicePort{
						Name:       name,
						Port:       int32(port),
						TargetPort: intstr.FromInt(port),
						Protocol:   core.Protocol(proto),
					},
				)
			}
		}
		ingressRules = append(ingressRules, buildIngressRuleProto(port, proto, cidrs))
	}
	if cell.Spec.EffectiveRole() == v1alpha1.CellRoleDialer {
		for _, g := range cell.ListenerGroups() {
			if !g.Active {
				continue
			}
			for _, p := range g.Entries {
				r := p.Route
				if !r.IsEnabled() {
					continue
				}
				for _, proto := range p.Transports {
					addPort(
						fmt.Sprintf("%s-%d", strings.ToLower(proto), r.Listen.Port),
						r.Listen.Port,
						proto,
						r.Sources.CIDRs,
						true,
					)
				}
			}
		}
	}
	container := hardenedContainer("cell", image, args)
	if h := cell.Spec.Health; h != nil {
		addPort("health", h.Port, "TCP", h.Sources.CIDRs, false)
		probe := func(path string) *core.Probe {
			return &core.Probe{
				ProbeHandler: core.ProbeHandler{
					HTTPGet: &core.HTTPGetAction{Path: path, Port: intstr.FromInt(h.Port)},
				},
			}
		}
		container.ReadinessProbe = probe("/readyz")
		container.LivenessProbe = probe("/healthz")
	}
	if m := cell.Spec.Metrics; m != nil {
		addPort("metrics", m.Port, "TCP", m.Sources.CIDRs, false)
	}
	if u := cell.Spec.UI; u != nil && u.Mode != "" && u.Mode != v1alpha1.UIModeOff {
		addPort("admin-ui", u.Port, "TCP", u.Sources.CIDRs, true)
	}
	container.Ports = containerPorts
	saName := cellResourceName(cell.Metadata.Name)
	runtimeCell := *cell
	// Only runtime inputs should change the pod hash. Annotations such as
	// renew-until and last-applied-configuration belong to the controller.
	runtimeCell.Metadata.Labels = nil
	runtimeCell.Metadata.Annotations = nil
	raw, err := DesiredJSON(&runtimeCell)
	if err != nil {
		return nil, fmt.Errorf("encode cell config: %w", err)
	}
	cellYAML, err := yaml.JSONToYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("marshal cell config: %w", err)
	}
	specSum := sha256.Sum256(cellYAML)
	specHash := hex.EncodeToString(specSum[:16])

	meta := metav1.ObjectMeta{Name: saName, Namespace: ns, Labels: labels}
	configMap := &core.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: meta,
		Data:       map[string]string{"cell.yaml": string(cellYAML)},
	}
	configMap.Name += "-config"
	sa := &core.ServiceAccount{
		TypeMeta:                     metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta:                   meta,
		AutomountServiceAccountToken: ptr.To(false),
	}
	template := cellTemplate(cell, container)
	template.Annotations = map[string]string{"alcatraz.kclj.io/spec-hash": specHash}
	deployment := &apps.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: meta,
		Spec: apps.DeploymentSpec{
			Replicas: ptr.To(int32(replicas)),
			Strategy: apps.DeploymentStrategy{Type: apps.RecreateDeploymentStrategyType},
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: template,
		},
	}
	var service *core.Service
	if len(servicePorts) > 0 {
		service = &core.Service{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
			ObjectMeta: meta,
			Spec: core.ServiceSpec{
				Selector: labels,
				Ports:    servicePorts,
				Type:     core.ServiceTypeClusterIP,
			},
		}
		if exp := cell.Spec.Exposure; exp != nil {
			service.Annotations = exp.Annotations
			if exp.ServiceType != "" {
				service.Spec.Type = core.ServiceType(exp.ServiceType)
			}
			if service.Spec.Type == core.ServiceTypeLoadBalancer ||
				service.Spec.Type == core.ServiceTypeNodePort {
				service.Spec.ExternalTrafficPolicy = core.ServiceExternalTrafficPolicy(
					exp.ExternalTrafficPolicy,
				)
			}
		}
	}
	policyMeta := meta
	policyMeta.Name += "-isolation"
	dnsPort := intstr.FromInt(53)
	netpol := &networking.NetworkPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: policyMeta,
		Spec: networking.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: labels},
			PolicyTypes: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
			Ingress: ingressRules,
			Egress: []networking.NetworkPolicyEgressRule{
				{
					To: []networking.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": "kube-system",
								},
							},
						},
					},
					Ports: []networking.NetworkPolicyPort{
						{Protocol: ptr.To(core.ProtocolUDP), Port: &dnsPort},
						{Protocol: ptr.To(core.ProtocolTCP), Port: &dnsPort},
					},
				},
				{
					To: []networking.NetworkPolicyPeer{
						{
							IPBlock: &networking.IPBlock{
								CIDR:   "0.0.0.0/0",
								Except: filterIPv4(egress.DeniedPrefixes),
							},
						},
						{
							IPBlock: &networking.IPBlock{
								CIDR:   "::/0",
								Except: filterIPv6(egress.DeniedPrefixes),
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
func BuildDeregisterJob(cell *v1alpha1.Cell, cfg RenderConfig) *batch.Job {
	ns, image := cfg.resolve(cell)
	template := cellTemplate(
		cell,
		hardenedContainer(
			"deregister",
			image,
			[]string{
				"deregister",
				"--config",
				"/etc/alcatraz/cell.yaml",
				"--state-dir",
				"/var/lib/alcatraz",
				"--secrets-dir",
				"/run/secrets",
			},
		),
	)
	template.Spec.RestartPolicy = core.RestartPolicyNever
	return &batch.Job{
		TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      cellResourceName(cell.Metadata.Name) + "-deregister",
			Namespace: ns,
			Labels:    template.Labels,
		},
		Spec: batch.JobSpec{
			BackoffLimit:          ptr.To(int32(1)),
			ActiveDeadlineSeconds: ptr.To(int64(300)),
			Template:              template,
		},
	}
}

func cellTemplate(cell *v1alpha1.Cell, container core.Container) core.PodTemplateSpec {
	name := cellResourceName(cell.Metadata.Name)
	return core.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: cellLabels(cell.Metadata.Name)},
		Spec: core.PodSpec{
			SecurityContext:              &core.PodSecurityContext{FSGroup: ptr.To(NonRootUID)},
			ServiceAccountName:           name,
			AutomountServiceAccountToken: ptr.To(false),
			Containers:                   []core.Container{container},
			Volumes:                      buildCellVolumes(cell, name),
		},
	}
}

// resolve returns the effective target namespace and Cell image for cell.
func (cfg RenderConfig) resolve(cell *v1alpha1.Cell) (ns, image string) {
	ns = cmp.Or(cfg.Namespace, cell.Metadata.Namespace, "default")
	image = cmp.Or(cfg.CellImage, DefaultCellImage)
	return ns, image
}

// cellResourceName returns the name shared by a Cell's ServiceAccount, Deployment, and Service
// (and the prefix of its ConfigMap, NetworkPolicy, and deregister Job).
func cellResourceName(cellName string) string {
	return "alcatraz-" + cellName
}

// cellLabels returns the labels applied to (and selecting) every warden-managed Cell resource.
func cellLabels(cellName string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":       "alcatraz-cell",
		"app.kubernetes.io/instance":   cellName,
		"app.kubernetes.io/managed-by": "warden",
	}
}

// hardenedContainer returns a non-root, read-only, capability-free container spec with the
// standard Cell volume mounts. Shared by the Cell Deployment and the deregister Job so both pods
// always carry identical hardening.
func hardenedContainer(name, image string, args []string) core.Container {
	return core.Container{
		Name:  name,
		Image: image,
		Args:  args,
		SecurityContext: &core.SecurityContext{
			RunAsNonRoot: ptr.To(
				true,
			),
			RunAsUser:                ptr.To(NonRootUID),
			RunAsGroup:               ptr.To(NonRootUID),
			ReadOnlyRootFilesystem:   ptr.To(true),
			AllowPrivilegeEscalation: ptr.To(false),
			Capabilities:             &core.Capabilities{Drop: []core.Capability{"ALL"}},
			SeccompProfile: &core.SeccompProfile{
				Type: core.SeccompProfileTypeRuntimeDefault,
			},
		},
		VolumeMounts: []core.VolumeMount{
			{Name: "config", MountPath: "/etc/alcatraz", ReadOnly: true},
			{Name: "state", MountPath: "/var/lib/alcatraz"},
			{Name: "tmp", MountPath: "/tmp"},
			{Name: "credentials", MountPath: "/run/secrets", ReadOnly: true},
		},
	}
}

func buildCellVolumes(cell *v1alpha1.Cell, name string) []core.Volume {
	state := core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{}}
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecyclePersistent {
		state = core.VolumeSource{
			PersistentVolumeClaim: &core.PersistentVolumeClaimVolumeSource{
				ClaimName: name + "-state",
			},
		}
	}
	return []core.Volume{
		{
			Name: "config",
			VolumeSource: core.VolumeSource{
				ConfigMap: &core.ConfigMapVolumeSource{
					LocalObjectReference: core.LocalObjectReference{Name: name + "-config"},
				},
			},
		},
		{Name: "state", VolumeSource: state},
		{
			Name: "tmp",
			VolumeSource: core.VolumeSource{
				EmptyDir: &core.EmptyDirVolumeSource{
					Medium:    core.StorageMediumMemory,
					SizeLimit: ptr.To(resource.MustParse("64Mi")),
				},
			},
		},
		{
			Name: "credentials",
			VolumeSource: core.VolumeSource{
				Projected: &core.ProjectedVolumeSource{Sources: collectProjectedSecrets(cell)},
			},
		},
	}
}

func collectProjectedSecrets(cell *v1alpha1.Cell) []core.VolumeProjection {
	refs := cell.References()
	seen := make(map[string]struct{}, len(refs))
	var sources []core.VolumeProjection
	for _, item := range refs {
		ref := item.Secret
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
		sources = append(
			sources,
			core.VolumeProjection{
				Secret: &core.SecretProjection{
					LocalObjectReference: core.LocalObjectReference{Name: ref.Name},
					Items:                []core.KeyToPath{{Key: key, Path: path}},
				},
			},
		)
	}
	return sources
}

func buildIngressRuleProto(
	port int,
	proto string,
	cidrs []string,
) networking.NetworkPolicyIngressRule {
	var rule networking.NetworkPolicyIngressRule
	for _, cidr := range cidrs {
		rule.From = append(
			rule.From,
			networking.NetworkPolicyPeer{IPBlock: &networking.IPBlock{CIDR: cidr}},
		)
	}
	rule.Ports = []networking.NetworkPolicyPort{
		{Protocol: ptr.To(core.Protocol(proto)), Port: ptr.To(intstr.FromInt(port))},
	}
	return rule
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
