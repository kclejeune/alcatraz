package warden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/fleet"
)

const fieldManager = "alcatraz-warden"

var (
	cellGVR = schema.GroupVersionResource{
		Group:    v1alpha1.Group,
		Version:  v1alpha1.Version,
		Resource: "cells",
	}
	saGVR      = schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}
	cmGVR      = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
	podGVR     = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	secretGVR  = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	serviceGVR = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	deployGVR  = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	netpolGVR  = schema.GroupVersionResource{
		Group:    "networking.k8s.io",
		Version:  "v1",
		Resource: "networkpolicies",
	}
	jobGVR = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
)

// ControllerOptions configures the live warden Kubernetes controller.
type ControllerOptions struct {
	Kubeconfig         string
	Namespaces         []string
	CellImage          string
	RequireImageDigest bool
	ResyncPeriod       time.Duration
	Logger             *slog.Logger
}

// Controller reconciles alcatraz.kclj.io/v1alpha1 Cell resources in-cluster.
type Controller struct {
	snapshot           atomic.Pointer[fleet.Snapshot]
	client             dynamic.Interface
	namespaces         []string
	cellImage          string
	requireImageDigest bool
	resync             time.Duration
	logger             *slog.Logger
}

// NewController creates a Controller connected to the Kubernetes API server.
func NewController(opts ControllerOptions) (*Controller, error) {
	var (
		cfg *rest.Config
		err error
	)
	if opts.Kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", opts.Kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
		if err != nil {
			cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
				clientcmd.NewDefaultClientConfigLoadingRules(),
				&clientcmd.ConfigOverrides{},
			).ClientConfig()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}

	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create dynamic k8s client: %w", err)
	}

	resync := opts.ResyncPeriod
	if resync <= 0 {
		resync = 30 * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	img := opts.CellImage
	if img == "" {
		img = DefaultCellImage
	}
	if opts.RequireImageDigest {
		if err := checkImageDigest(img); err != nil {
			return nil, err
		}
	}
	return &Controller{
		client:             dyn,
		namespaces:         opts.Namespaces,
		cellImage:          img,
		requireImageDigest: opts.RequireImageDigest,
		resync:             resync,
		logger:             logger,
	}, nil
}

// Run starts the reconciliation loop until ctx is cancelled.
func (c *Controller) Run(ctx context.Context) error {
	c.logger.Info("warden controller starting", "namespaces", c.namespaces, "resync", c.resync)
	ticker := time.NewTicker(c.resync)
	defer ticker.Stop()

	for {
		if err := c.reconcileAll(ctx); err != nil {
			c.logger.Warn("reconcile pass error", "error", err)
		}
		select {
		case <-ctx.Done():
			c.logger.Info("warden controller stopping")
			return nil
		case <-ticker.C:
		}
	}
}

// forEachCell lists Cell resources in each watched namespace and calls fn for every item. A list
// failure is reported after all other namespaces have been processed.
func (c *Controller) forEachCell(
	ctx context.Context,
	fn func(u *unstructured.Unstructured),
) error {
	targets := c.namespaces
	if len(targets) == 0 {
		targets = []string{metav1.NamespaceAll}
	}
	var failures []error
	for _, ns := range targets {
		list, err := c.client.Resource(cellGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			failures = append(failures, fmt.Errorf("list cells in %q: %w", ns, err))
			continue
		}
		for i := range list.Items {
			fn(&list.Items[i])
		}
	}
	return errors.Join(failures...)
}

func decodeCell(u *unstructured.Unstructured) (v1alpha1.Cell, error) {
	var cell v1alpha1.Cell
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return cell, err
	}
	if err := json.Unmarshal(raw, &cell); err != nil {
		return cell, fmt.Errorf("decode cell: %w", err)
	}
	return cell, nil
}

func (c *Controller) reconcileAll(ctx context.Context) error {
	now := time.Now().UTC()
	summaries := []fleet.CellSummary{}
	err := c.forEachCell(ctx, func(u *unstructured.Unstructured) {
		reconcileErr := c.reconcileOne(ctx, u)
		if reconcileErr != nil {
			c.logger.Warn(
				"reconcile cell failed",
				"namespace", u.GetNamespace(),
				"name", u.GetName(),
				"error", reconcileErr,
			)
		}
		if cell, e := decodeCell(u); e == nil {
			summary := summarizeCell(u, &cell, now)
			if reconcileErr != nil {
				// The status write itself can fail, leaving an old Ready condition.
				summary.Up = false
				summary.Error = reconcileErr.Error()
				if summary.Phase != "Invalid" && !strings.HasSuffix(summary.Phase, "Failed") {
					summary.Phase = "ReconcileFailed"
				}
			}
			summaries = append(summaries, summary)
		} else {
			summaries = append(
				summaries,
				fleet.CellSummary{
					Name:        u.GetName(),
					Namespace:   u.GetNamespace(),
					ConfigOnly:  true,
					LastChecked: now,
					Error:       e.Error(),
					Phase:       "Invalid",
				},
			)
		}
	})

	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].Namespace != summaries[j].Namespace {
			return summaries[i].Namespace < summaries[j].Namespace
		}
		return summaries[i].Name < summaries[j].Name
	})
	snap := fleet.Snapshot{
		Mode:        "fleet",
		Cells:       summaries,
		Totals:      fleet.ComputeTotals(summaries),
		GeneratedAt: now,
	}
	snap.Partial = err != nil
	c.snapshot.Store(&snap)
	return err
}

// Snapshot shares the latest reconciliation observation with all dashboard readers.
func (c *Controller) Snapshot(context.Context) (fleet.Snapshot, error) {
	if s := c.snapshot.Load(); s != nil {
		return *s, nil
	}
	return fleet.Snapshot{}, errors.New("awaiting initial reconciliation")
}

func summarizeCell(
	u *unstructured.Unstructured,
	cell *v1alpha1.Cell,
	now time.Time,
) fleet.CellSummary {
	cidrSet := make(map[string]struct{})
	if cell.Spec.Sources != nil {
		for _, cidr := range cell.Spec.Sources.CIDRs {
			cidrSet[cidr] = struct{}{}
		}
	}
	routes := make([]fleet.RouteBrief, 0, len(cell.Spec.Routes))
	activeCount := 0
	for _, rt := range cell.Spec.Routes {
		enabled := rt.IsEnabled()
		if enabled {
			activeCount++
		}
		var hasCrowdSec bool
		if eff := rt.EffectiveSources(cell.Spec.Sources); eff != nil {
			for _, cidr := range eff.CIDRs {
				cidrSet[cidr] = struct{}{}
			}
			hasCrowdSec = eff.CrowdSec != nil && eff.CrowdSec.Enabled
		}
		routes = append(routes, fleet.RouteBrief{
			Name:     rt.Name,
			Protocol: string(rt.Listen.Protocol),
			Port:     rt.Listen.Port,
			Upstream: net.JoinHostPort(rt.Upstream.Host, strconv.Itoa(rt.Upstream.Port)),
			Enabled:  enabled,
			AuthMode: string(rt.Auth.Inbound.Mode),
			Hosts:    rt.Listen.Hosts,
			Paths:    rt.Listen.Paths,
			CrowdSec: hasCrowdSec,
		})
	}
	phase := ""
	for _, condition := range cell.Status.Conditions {
		if condition.Type == "Ready" {
			phase = condition.Reason
			break
		}
	}
	if u.GetDeletionTimestamp() != nil && phase != "TeardownFailed" {
		phase = "Deleting"
	}
	return fleet.CellSummary{
		Phase:            phase,
		Name:             cell.Metadata.Name,
		Namespace:        u.GetNamespace(),
		Driver:           cell.Spec.Overlay.Driver,
		Role:             string(cell.Spec.EffectiveRole()),
		OverlayNetwork:   cell.Spec.Overlay.Driver,
		UIURL:            u.GetAnnotations()["alcatraz.kclj.io/ui-url"],
		Up:               isCellReady(u),
		RoutesTotal:      len(routes),
		RoutesConfigured: activeCount,
		ConfigOnly:       true,
		SourceCIDRs:      fleet.SortedKeys(cidrSet),
		Routes:           routes,
		LastChecked:      now,
	}
}

func isCellReady(u *unstructured.Unstructured) bool {
	if u.GetDeletionTimestamp() != nil {
		return false
	}
	gen, _, _ := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
	if gen != u.GetGeneration() {
		return false
	}
	conds, found, err := unstructured.NestedSlice(u.Object, "status", "conditions")
	if err != nil || !found {
		return false
	}
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if m["type"] == "Ready" && m["status"] == "True" {
			return true
		}
	}
	return false
}

func (c *Controller) reconcileOne(
	ctx context.Context,
	obj *unstructured.Unstructured,
) (result error) {
	cell, err := decodeCell(obj)
	if err != nil {
		return errors.Join(
			err,
			c.patchStatus(ctx, obj, cell.Status.ExpiresAt, "Invalid", err.Error()),
		)
	}
	ns := obj.GetNamespace()
	cell.Metadata.Namespace = ns

	phase := "Invalid"
	defer func() {
		if result != nil {
			result = errors.Join(
				result,
				c.patchStatus(ctx, obj, cell.Status.ExpiresAt, phase, result.Error()),
			)
		}
	}()
	// Handle deletion with finalizer.
	if obj.GetDeletionTimestamp() != nil {
		phase = "TeardownFailed"
		if !slices.Contains(obj.GetFinalizers(), FinalizerName) {
			return nil
		}
		return c.handleDelete(ctx, obj, &cell)
	}

	if err := cell.Validate(); err != nil {
		return err
	}
	phase = "ApplyFailed"
	// Ensure finalizer is attached.
	finalizers := obj.GetFinalizers()
	if !slices.Contains(finalizers, FinalizerName) {
		finalizers = append(finalizers, FinalizerName)
		patch, _ := json.Marshal(map[string]any{
			"metadata": map[string]any{"finalizers": finalizers},
		})
		if _, err := c.client.Resource(cellGVR).Namespace(ns).Patch(
			ctx, obj.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
		); err != nil {
			return fmt.Errorf("add finalizer: %w", err)
		}
	}

	saName := cellResourceName(cell.Metadata.Name)
	if !cell.Spec.IsEnabled() {
		if _, err := c.scaleToZero(ctx, ns, saName); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("scale down disabled deployment: %w", err)
		}
	}

	// Compute ephemeral expiresAt once and persist to status BEFORE creating/updating the
	// Deployment so a status-write failure can never repeatedly extend the TTL or churn pods.
	var expiresAt *time.Time
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecycleEphemeral {
		if raw := obj.GetAnnotations()["alcatraz.kclj.io/renew-until"]; raw != "" {
			t, e := time.Parse(time.RFC3339, raw)
			if e != nil {
				phase = "Invalid"
				return fmt.Errorf("renew-until must be RFC3339: %w", e)
			}
			expiresAt = &t
		} else if cell.Status.ExpiresAt != nil {
			expiresAt = cell.Status.ExpiresAt
		} else {
			t := time.Now().UTC().Add(cell.Spec.Lifecycle.EffectiveTTL())
			expiresAt = &t
		}
		if cell.Status.ExpiresAt == nil || !cell.Status.ExpiresAt.Equal(*expiresAt) {
			if e := c.patchStatus(ctx, obj, expiresAt, "Accepted"); e != nil {
				return e
			}
			cell.Status.ExpiresAt = expiresAt
		}
	}
	expired := expiresAt != nil && !time.Now().UTC().Before(*expiresAt)
	if expired {
		// Ensure a TTL expiry scales down an existing Deployment even if subsequent Service or
		// manifest reconciliation encounters an error.
		if _, err := c.scaleToZero(ctx, ns, saName); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("scale down expired deployment: %w", err)
		}
	}

	plan, err := BuildPlan(&cell, RenderConfig{
		CellImage:          c.cellImage,
		Namespace:          ns,
		ExpiresAt:          expiresAt,
		RequireImageDigest: c.requireImageDigest,
	})
	if err != nil {
		return err
	}

	// Apply NetworkPolicy, ConfigMap, ServiceAccount, and Service BEFORE Deployment so no Cell
	// pod can start before its egress isolation policy and config are in place.
	if err := c.apply(ctx, netpolGVR, ns, saName+"-isolation", plan.NetworkPolicy); err != nil {
		return err
	}
	if err := c.apply(ctx, cmGVR, ns, saName+"-config", plan.ConfigMap); err != nil {
		return err
	}
	if err := c.apply(ctx, saGVR, ns, saName, plan.ServiceAccount); err != nil {
		return err
	}
	if err := c.applyService(ctx, obj, false, plan.Service); err != nil {
		return err
	}
	if err := c.applyService(ctx, obj, true, plan.UIService); err != nil {
		return err
	}
	if err := c.apply(ctx, deployGVR, ns, saName, plan.Deployment); err != nil {
		return err
	}

	dep, e := c.client.Resource(deployGVR).Namespace(ns).Get(ctx, saName, metav1.GetOptions{})
	if e != nil {
		phase = "ObservationFailed"
		return e
	}
	phase, message := observedPhase(dep, &cell, expired)
	return c.patchStatus(ctx, obj, expiresAt, phase, message)
}

func observedPhase(
	dep *unstructured.Unstructured,
	cell *v1alpha1.Cell,
	expired bool,
) (string, string) {
	phase := workloadPhase(dep)
	message := ""
	if expired || !cell.Spec.IsEnabled() {
		phase = "Pending"
		replicas, _, _ := unstructured.NestedInt64(dep.Object, "status", "replicas")
		observed, _, _ := unstructured.NestedInt64(dep.Object, "status", "observedGeneration")
		if observed >= dep.GetGeneration() && replicas == 0 {
			phase = "Disabled"
			if expired {
				phase = "Expired"
			}
		}
	} else if phase == "Ready" && cell.Spec.Health == nil {
		phase = "Unverified"
		message = "Deployment available. Configure spec.health to verify the overlay and listeners."
	} else if phase == "RolloutFailed" {
		message = "Inspect Deployment " + dep.GetName() + " conditions and pod events for rollout failures."
	}
	return phase, message
}

func (c *Controller) handleDelete(
	ctx context.Context,
	obj *unstructured.Unstructured,
	cell *v1alpha1.Cell,
) error {
	ns := obj.GetNamespace()
	saName := cellResourceName(cell.Metadata.Name)

	waiting := func(message string) error {
		return c.patchStatus(ctx, obj, cell.Status.ExpiresAt, "Deleting", message)
	}
	// Scale Deployment down to 0 and fail closed on transient errors so pods stop before
	// deregistration or NetworkPolicy removal.
	if dep, err := c.scaleToZero(ctx, ns, saName); err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("scale down deployment for delete: %w", err)
		}
	} else {
		gen := dep.GetGeneration()
		obsGen, _, _ := unstructured.NestedInt64(dep.Object, "status", "observedGeneration")
		reps, _, _ := unstructured.NestedInt64(dep.Object, "status", "replicas")
		if obsGen < gen || reps > 0 {
			c.logger.Info(
				"waiting for deployment scale-down to settle before teardown",
				"cell",
				cell.Metadata.Name,
				"replicas",
				reps,
			)
			return waiting("Waiting for Deployment scale-down.")
		}
	}

	// Wait until all non-deregister Cell pods have terminated before starting persistent
	// deregistration or removing the Cell's NetworkPolicy.
	podList, err := c.client.Resource(podGVR).Namespace(ns).List(ctx, metav1.ListOptions{
		LabelSelector: labels.SelectorFromSet(cellLabels(cell.Metadata.Name)).String(),
	})
	if err != nil {
		return fmt.Errorf("list cell pods before teardown: %w", err)
	}
	jobName := saName + "-deregister"
	for _, pod := range podList.Items {
		if pod.GetLabels()["job-name"] == jobName {
			continue
		}
		phase, _, _ := unstructured.NestedString(pod.Object, "status", "phase")
		if phase != "Succeeded" && phase != "Failed" {
			c.logger.Info(
				"waiting for cell pod to terminate before teardown",
				"cell",
				cell.Metadata.Name,
				"pod",
				pod.GetName(),
				"phase",
				phase,
			)
			return waiting("Waiting for cell pods to terminate.")
		}
	}

	completed, _, _ := unstructured.NestedString(obj.Object, "status", "deregisteredUID")
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecyclePersistent &&
		(completed == "" || completed != string(obj.GetUID())) {
		existingJob, err := c.client.Resource(jobGVR).
			Namespace(ns).
			Get(ctx, jobName, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("get deregister job: %w", err)
			}
			job := BuildDeregisterJob(cell, RenderConfig{CellImage: c.cellImage, Namespace: ns})
			job.Annotations = map[string]string{
				"alcatraz.kclj.io/cell-uid": string(obj.GetUID()),
			}
			if applyErr := c.apply(ctx, jobGVR, ns, jobName, job); applyErr != nil {
				return fmt.Errorf("create deregister job: %w", applyErr)
			}
			c.logger.Info(
				"created persistent deregister job",
				"cell",
				cell.Metadata.Name,
				"job",
				jobName,
			)
			return waiting("Waiting for deregistration to finish.")
		}

		if existingJob.GetAnnotations()["alcatraz.kclj.io/cell-uid"] != string(obj.GetUID()) {
			return fmt.Errorf(
				"job %s belongs to a previous cell UID; inspect it and remove it after it terminates to resume teardown",
				jobName,
			)
		}
		complete, failed, failReason := inspectJobTerminalCondition(existingJob.Object)
		if failed {
			return fmt.Errorf(
				"persistent deregister job %q failed (%s); preserving finalizer and credentials",
				jobName,
				failReason,
			)
		}
		if !complete {
			c.logger.Info(
				"waiting for persistent deregister job",
				"cell",
				cell.Metadata.Name,
				"job",
				jobName,
			)
			return waiting("Waiting for deregistration to finish.")
		}
		// Commit proof before removing any job dependencies. A later retry may see no Job.
		proof, _ := json.Marshal(
			map[string]any{
				"metadata": map[string]any{"uid": obj.GetUID()},
				"status":   map[string]any{"deregisteredUID": obj.GetUID()},
			},
		)
		if _, e := c.client.Resource(cellGVR).
			Namespace(ns).
			Patch(ctx, obj.GetName(), types.MergePatchType, proof, metav1.PatchOptions{}, "status"); e != nil {
			return e
		}
	}
	for _, ui := range []bool{false, true} {
		if err := c.applyService(ctx, obj, ui, nil); err != nil {
			return err
		}
	}
	type target struct {
		gvr  schema.GroupVersionResource
		name string
	}
	targets := []target{
		{deployGVR, saName},
		{netpolGVR, saName + "-isolation"},
		{cmGVR, saName + "-config"},
		{saGVR, saName},
	}
	if cell.Spec.Lifecycle.DeleteCredentials && cell.Spec.Overlay.CredentialsRef != nil {
		targets = append(targets, target{secretGVR, cell.Spec.Overlay.CredentialsRef.Name})
	}
	targets = append(targets, target{jobGVR, jobName})
	bg := metav1.DeletePropagationBackground
	for _, t := range targets {
		var opts metav1.DeleteOptions
		if t.gvr == jobGVR {
			opts.PropagationPolicy = &bg
		}
		if err := c.client.Resource(t.gvr).Namespace(ns).Delete(ctx, t.name, opts); err != nil &&
			!apierrors.IsNotFound(err) {
			return fmt.Errorf("delete %s/%s: %w", t.gvr.Resource, t.name, err)
		}
	}

	// Remove finalizer.
	var remaining []string
	for _, f := range obj.GetFinalizers() {
		if f != FinalizerName {
			remaining = append(remaining, f)
		}
	}
	patch, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"finalizers": remaining},
	})
	_, err = c.client.Resource(cellGVR).Namespace(ns).Patch(
		ctx, obj.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
	)
	return err
}

// scaleToZero merge-patches the named Deployment to zero replicas and returns the patched object.
func (c *Controller) scaleToZero(
	ctx context.Context,
	ns, name string,
) (*unstructured.Unstructured, error) {
	return c.client.Resource(deployGVR).Namespace(ns).Patch(
		ctx, name, types.MergePatchType, []byte(`{"spec":{"replicas":0}}`), metav1.PatchOptions{},
	)
}

// DesiredJSON excludes observed fields from both apply requests and offline manifests.
func DesiredJSON(doc any) ([]byte, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var desired map[string]json.RawMessage
	if err = json.Unmarshal(raw, &desired); err != nil {
		return nil, err
	}
	delete(desired, "status")
	return json.Marshal(desired)
}

// applyService uses a create or a version-checked apply, so a concurrent replacement
// cannot be overwritten. Legacy data Services predate the Cell UID annotation.
func (c *Controller) applyService(
	ctx context.Context,
	obj *unstructured.Unstructured,
	ui bool,
	svc *core.Service,
) error {
	ns, cell := obj.GetNamespace(), obj.GetName()
	name := serviceName(cell, ui)
	api := c.client.Resource(serviceGVR).Namespace(ns)
	live, err := api.Get(ctx, name, metav1.GetOptions{})
	missing := apierrors.IsNotFound(err)
	if err != nil && !missing {
		return err
	}
	const uidKey = "alcatraz.kclj.io/cell-uid"
	if !missing {
		for key, value := range cellLabels(cell) {
			if live.GetLabels()[key] != value {
				return fmt.Errorf("service %s is not owned by Cell %s", name, cell)
			}
		}
		uid := live.GetAnnotations()[uidKey]
		if (uid != "" || ui) && uid != string(obj.GetUID()) {
			return fmt.Errorf("service %s belongs to a different Cell UID", name)
		}
		if owner := metav1.GetControllerOf(live); owner != nil && owner.UID != obj.GetUID() {
			return fmt.Errorf("service %s has another controller", name)
		}
	}
	if svc == nil {
		if missing {
			return nil
		}
		uid, version := live.GetUID(), live.GetResourceVersion()
		err = api.Delete(
			ctx,
			name,
			metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version},
			},
		)
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	desired := svc.DeepCopy()
	if desired.Annotations == nil {
		desired.Annotations = map[string]string{}
	}
	desired.Annotations[uidKey] = string(obj.GetUID())
	if missing {
		data, err := DesiredJSON(desired)
		if err != nil {
			return err
		}
		u := &unstructured.Unstructured{}
		if err = json.Unmarshal(data, u); err != nil {
			return err
		}
		_, err = api.Create(ctx, u, metav1.CreateOptions{FieldManager: fieldManager})
		return err
	}
	desired.ResourceVersion = live.GetResourceVersion()
	return c.apply(ctx, serviceGVR, ns, name, desired)
}

func (c *Controller) apply(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	ns, name string,
	doc any,
) error {
	data, err := DesiredJSON(doc)
	if err != nil {
		return err
	}
	force := true
	_, err = c.client.Resource(gvr).Namespace(ns).Patch(
		ctx,
		name,
		types.ApplyPatchType,
		data,
		metav1.PatchOptions{FieldManager: fieldManager, Force: &force},
	)
	return err
}

func workloadPhase(dep *unstructured.Unstructured) string {
	get := func(k string) int64 { n, _, _ := unstructured.NestedInt64(dep.Object, "status", k); return n }
	if get("observedGeneration") < dep.GetGeneration() {
		return "Pending"
	}
	if get("updatedReplicas") == 1 && get("availableReplicas") == 1 && get("readyReplicas") == 1 {
		return "Ready"
	}
	conditions, _, _ := unstructured.NestedSlice(dep.Object, "status", "conditions")
	for _, raw := range conditions {
		if m, ok := raw.(map[string]any); ok &&
			(m["reason"] == "ProgressDeadlineExceeded" || m["type"] == "ReplicaFailure" && m["status"] == "True") {
			return "RolloutFailed"
		}
	}
	return "Pending"
}

func (c *Controller) patchStatus(
	ctx context.Context,
	obj *unstructured.Unstructured,
	expires *time.Time,
	phase string,
	details ...string,
) error {
	old, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	var conditions []any
	for _, k := range []string{"Accepted", "Applied", "Ready", "Disabled", "Expired", "Degraded"} {
		yes := phase == k
		switch k {
		case "Accepted":
			yes = phase != "Invalid"
		case "Applied":
			yes = phase == "Pending" || phase == "Ready" || phase == "Disabled" ||
				phase == "Expired" ||
				phase == "RolloutFailed" || phase == "Unverified"
		case "Degraded":
			yes = strings.HasSuffix(phase, "Failed") || phase == "Invalid"
		}
		value := "False"
		if yes {
			value = "True"
		}
		transition := time.Now().UTC().Format(time.RFC3339)
		for _, raw := range old {
			if prev, ok := raw.(map[string]any); ok && prev["type"] == k &&
				prev["status"] == value {
				if t, ok := prev["lastTransitionTime"].(string); ok {
					transition = t
				}
			}
		}
		conditions = append(
			conditions,
			map[string]any{
				"type":               k,
				"status":             value,
				"reason":             phase,
				"message":            strings.Join(details, " "),
				"lastTransitionTime": transition,
			},
		)
	}
	status := map[string]any{
		"observedGeneration": obj.GetGeneration(),
		"conditions":         conditions,
	}
	// A malformed spec can fail decoding before status is read. Never erase
	// a previously acknowledged deadline when reporting reconciliation errors.
	if expires != nil {
		status["expiresAt"] = expires.UTC().Format(time.RFC3339Nano)
	} else if phase != "Invalid" && phase != "Deleting" && !strings.HasSuffix(phase, "Failed") {
		status["expiresAt"] = nil
	}
	changed := false
	for k, v := range status {
		prev, _, _ := unstructured.NestedFieldNoCopy(obj.Object, "status", k)
		if !reflect.DeepEqual(prev, v) {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	patch, _ := json.Marshal(
		map[string]any{"metadata": map[string]any{"uid": obj.GetUID()}, "status": status},
	)
	updated, err := c.client.Resource(cellGVR).
		Namespace(obj.GetNamespace()).
		Patch(ctx, obj.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}, "status")
	if err == nil {
		obj.Object["status"] = updated.Object["status"]
	}
	return err
}

func inspectJobTerminalCondition(obj map[string]any) (complete, failed bool, failReason string) {
	conds, found, err := unstructured.NestedSlice(obj, "status", "conditions")
	if err != nil || !found {
		return false, false, ""
	}
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		condType, _ := m["type"].(string)
		condStatus, _ := m["status"].(string)
		if condStatus != "True" {
			continue
		}
		switch condType {
		case "Complete":
			return true, false, ""
		case "Failed":
			reason, _ := m["reason"].(string)
			if reason == "" {
				reason = "JobFailed"
			}
			return false, true, reason
		}
	}
	return false, false, ""
}
