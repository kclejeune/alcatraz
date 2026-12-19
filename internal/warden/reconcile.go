package warden

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/distribution/reference"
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
	DefaultCellImage = "ghcr.io/kclejeune/alcatraz:v0.1.0"
	NonRootUID       = int64(65532)
)

// RenderConfig controls how warden renders Kubernetes resources for a Cell.
type RenderConfig struct {
	CellImage          string
	Namespace          string
	Now                time.Time
	ExpiresAt          *time.Time
	RequireImageDigest bool
}

// ReconcilePlan contains the deterministic set of Kubernetes manifests for a Cell.
type ReconcilePlan struct {
	ConfigMap      *core.ConfigMap
	ServiceAccount *core.ServiceAccount
	Deployment     *apps.Deployment
	Service        *core.Service
	UIService      *core.Service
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
	if cfg.RequireImageDigest {
		if err := checkImageDigest(image); err != nil {
			return nil, err
		}
	}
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
		"cell",
		"--config", "/etc/alcatraz/cell.yaml",
		"--state-dir", "/var/lib/alcatraz",
		"--secrets-dir", "/run/secrets",
		"--require-egress-filter",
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
	container := hardenedContainer("cell", image, args, cell.Spec.Resources)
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
	// Never add admin-ui to the data-plane Service; give it a dedicated internal Service with an
	// independent publication policy so LoadBalancer/NodePort exposure cannot accidentally expose
	// the Admin UI.
	if u := cell.Spec.UI; u.IsEnabled() {
		addPort("admin-ui", u.Port, "TCP", u.Sources.CIDRs, false)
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
		service = buildService(meta, labels, servicePorts, cell.Spec.Exposure)
		service.Name = serviceName(cell.Metadata.Name, false)
	}
	var uiService *core.Service
	if u := cell.Spec.UI; u.IsEnabled() {
		uiMeta := meta
		uiMeta.Name = serviceName(cell.Metadata.Name, true)
		uiPorts := []core.ServicePort{{
			Name:       "admin-ui",
			Port:       int32(u.Port),
			TargetPort: intstr.FromInt(u.Port),
			Protocol:   core.ProtocolTCP,
		}}
		uiService = buildService(uiMeta, labels, uiPorts, u.Exposure)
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
		UIService:      uiService,
		NetworkPolicy:  netpol,
	}, nil
}

func buildService(
	meta metav1.ObjectMeta,
	labels map[string]string,
	ports []core.ServicePort,
	exp *v1alpha1.ExposureSpec,
) *core.Service {
	svc := &core.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: meta,
		Spec: core.ServiceSpec{
			Selector: labels,
			Ports:    ports,
			Type:     core.ServiceTypeClusterIP,
		},
	}
	if exp != nil {
		svc.Annotations = exp.Annotations
		if exp.ServiceType != "" {
			svc.Spec.Type = core.ServiceType(exp.ServiceType)
		}
		if svc.Spec.Type == core.ServiceTypeLoadBalancer ||
			svc.Spec.Type == core.ServiceTypeNodePort {
			svc.Spec.ExternalTrafficPolicy = core.ServiceExternalTrafficPolicy(
				exp.ExternalTrafficPolicy,
			)
		}
	}
	return svc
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
				"cell",
				"deregister",
				"--config",
				"/etc/alcatraz/cell.yaml",
				"--state-dir",
				"/var/lib/alcatraz",
				"--secrets-dir",
				"/run/secrets",
			},
			cell.Spec.Resources,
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
			SecurityContext: &core.PodSecurityContext{
				RunAsNonRoot: ptr.To(true),
				RunAsUser:    ptr.To(NonRootUID),
				RunAsGroup:   ptr.To(NonRootUID),
				FSGroup:      ptr.To(NonRootUID),
				SeccompProfile: &core.SeccompProfile{
					Type: core.SeccompProfileTypeRuntimeDefault,
				},
			},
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

// CheckImageDigest rejects images not pinned by an immutable @sha256: digest.
func CheckImageDigest(image string) error {
	return checkImageDigest(cmp.Or(image, DefaultCellImage))
}

// checkImageDigest rejects images referenced by a mutable tag.
func checkImageDigest(image string) error {
	ref, err := reference.ParseNormalizedNamed(image)
	digested, ok := ref.(reference.Digested)
	if err != nil || !ok || digested.Digest().Algorithm() != "sha256" {
		return fmt.Errorf("cell image %q must be pinned by @sha256: digest", image)
	}
	return nil
}

// Service names occupy disjoint namespaces, even for names ending in "-ui".
func serviceName(cell string, ui bool) string {
	prefix := "alcatraz-"
	if ui {
		prefix = "alcui-"
	}
	if len(prefix)+len(cell) <= 63 {
		return prefix + cell
	}
	sum := sha256.Sum256([]byte(cell))
	if ui {
		return fmt.Sprintf("alcuihash-%x", sum[:24])
	}
	return fmt.Sprintf("alcdatahash-%x", sum[:24])
}

// cellResourceName returns the name shared by a Cell's ServiceAccount and Deployment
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

// hardenedContainer returns a non-root, read-only, capability-free container spec with bounded
// resource defaults (and optional per-cell overrides) and standard Cell volume mounts. Shared by
// the Cell Deployment and the deregister Job so both pods always carry identical hardening.
func hardenedContainer(
	name, image string,
	args []string,
	res *v1alpha1.CellResources,
) core.Container {
	return core.Container{
		Name:      name,
		Image:     image,
		Args:      args,
		Resources: buildContainerResources(res),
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

func buildContainerResources(res *v1alpha1.CellResources) core.ResourceRequirements {
	reqs := core.ResourceList{
		core.ResourceCPU:              resource.MustParse("50m"),
		core.ResourceMemory:           resource.MustParse("64Mi"),
		core.ResourceEphemeralStorage: resource.MustParse("64Mi"),
	}
	lims := core.ResourceList{
		core.ResourceCPU:              resource.MustParse("500m"),
		core.ResourceMemory:           resource.MustParse("256Mi"),
		core.ResourceEphemeralStorage: resource.MustParse("256Mi"),
	}
	apply := func(dst core.ResourceList, q *v1alpha1.ResourceQuantities) {
		if q == nil {
			return
		}
		for name, raw := range map[core.ResourceName]string{
			core.ResourceCPU:              q.CPU,
			core.ResourceMemory:           q.Memory,
			core.ResourceEphemeralStorage: q.EphemeralStorage,
		} {
			dst[name] = quantityOr(raw, dst[name])
		}
	}
	if res != nil {
		apply(reqs, res.Requests)
		apply(lims, res.Limits)
	}
	return core.ResourceRequirements{
		Requests: reqs,
		Limits:   lims,
	}
}

// quantityOr parses a positive quantity override, keeping the bounded default when raw is unset or
// invalid.
func quantityOr(raw string, def resource.Quantity) resource.Quantity {
	if q, err := resource.ParseQuantity(raw); err == nil && q.Sign() > 0 {
		return q
	}
	return def
}

func buildCellVolumes(cell *v1alpha1.Cell, name string) []core.Volume {
	stateLimit := resource.MustParse("128Mi")
	if res := cell.Spec.Resources; res != nil {
		stateLimit = quantityOr(res.StateSizeLimit, stateLimit)
	}
	state := core.VolumeSource{
		EmptyDir: &core.EmptyDirVolumeSource{
			SizeLimit: ptr.To(stateLimit),
		},
	}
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
