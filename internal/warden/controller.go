package warden

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sort"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	Kubeconfig   string
	Namespaces   []string
	CellImage    string
	ResyncPeriod time.Duration
	Logger       *slog.Logger
}

// Controller reconciles alcatraz.kclj.io/v1alpha1 Cell resources in-cluster.
type Controller struct {
	client     dynamic.Interface
	namespaces []string
	cellImage  string
	resync     time.Duration
	logger     *slog.Logger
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
	return &Controller{
		client:     dyn,
		namespaces: opts.Namespaces,
		cellImage:  img,
		resync:     resync,
		logger:     logger,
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

func (c *Controller) reconcileAll(ctx context.Context) error {
	targets := c.namespaces
	if len(targets) == 0 {
		targets = []string{metav1.NamespaceAll}
	}
	for _, ns := range targets {
		list, err := c.client.Resource(cellGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return fmt.Errorf("list cells in %q: %w", ns, err)
		}
		for i := range list.Items {
			if err := c.reconcileOne(ctx, &list.Items[i]); err != nil {
				c.logger.Warn(
					"reconcile cell failed",
					"namespace", list.Items[i].GetNamespace(),
					"name", list.Items[i].GetName(),
					"error", err,
				)
			}
		}
	}
	return nil
}

// Snapshot implements fleet.Source by listing watched Kubernetes Cell resources and summarizing
// their spec and status into a read-only Fleet Snapshot.
func (c *Controller) Snapshot(ctx context.Context) (fleet.Snapshot, error) {
	targets := c.namespaces
	if len(targets) == 0 {
		targets = []string{metav1.NamespaceAll}
	}
	now := time.Now().UTC()
	var summaries []fleet.CellSummary
	for _, ns := range targets {
		list, err := c.client.Resource(cellGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return fleet.Snapshot{}, fmt.Errorf("list cells in %q: %w", ns, err)
		}
		for i := range list.Items {
			u := &list.Items[i]
			raw, err := json.Marshal(u.Object)
			if err != nil {
				continue
			}
			var cellObj v1alpha1.Cell
			if err := json.Unmarshal(raw, &cellObj); err != nil {
				continue
			}
			ready := isCellReady(u)
			uiURL := ""
			if ann := u.GetAnnotations(); ann != nil {
				uiURL = ann["alcatraz.kclj.io/ui-url"]
			}
			cidrSet := make(map[string]struct{})
			if cellObj.Spec.Sources != nil {
				for _, cidr := range cellObj.Spec.Sources.CIDRs {
					cidrSet[cidr] = struct{}{}
				}
			}
			routes := make([]fleet.RouteBrief, 0, len(cellObj.Spec.Routes))
			activeCount := 0
			for _, rt := range cellObj.Spec.Routes {
				enabled := rt.IsEnabled()
				if enabled {
					activeCount++
				}
				eff := rt.EffectiveSources(cellObj.Spec.Sources)
				var hasCrowdSec bool
				if eff != nil {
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
			var cidrs []string
			for cidr := range cidrSet {
				cidrs = append(cidrs, cidr)
			}
			sort.Strings(cidrs)
			summaries = append(summaries, fleet.CellSummary{
				Name:           cellObj.Metadata.Name,
				Namespace:      u.GetNamespace(),
				Driver:         cellObj.Spec.Overlay.Driver,
				Role:           string(cellObj.Spec.EffectiveRole()),
				OverlayNetwork: cellObj.Spec.Overlay.Driver,
				UIURL:          uiURL,
				Up:             ready,
				RoutesTotal:    len(routes),
				RoutesActive:   activeCount,
				SourceCIDRs:    cidrs,
				Routes:         routes,
				LastChecked:    now,
			})
		}
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].Namespace != summaries[j].Namespace {
			return summaries[i].Namespace < summaries[j].Namespace
		}
		return summaries[i].Name < summaries[j].Name
	})
	return fleet.Snapshot{
		Mode:        "fleet",
		Cells:       summaries,
		Totals:      fleet.ComputeTotals(summaries),
		GeneratedAt: now,
	}, nil
}

func isCellReady(u *unstructured.Unstructured) bool {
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

func (c *Controller) reconcileOne(ctx context.Context, obj *unstructured.Unstructured) error {
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return err
	}
	var cell v1alpha1.Cell
	if err := json.Unmarshal(raw, &cell); err != nil {
		return fmt.Errorf("decode cell: %w", err)
	}
	ns := obj.GetNamespace()
	cell.Metadata.Namespace = ns

	// Handle deletion with finalizer.
	if obj.GetDeletionTimestamp() != nil {
		return c.handleDelete(ctx, obj, &cell)
	}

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

	saName := "alcatraz-" + cell.Metadata.Name
	if !cell.Spec.IsEnabled() {
		scalePatch := []byte(`{"spec":{"replicas":0}}`)
		if _, err := c.client.Resource(deployGVR).Namespace(ns).Patch(
			ctx, saName, types.MergePatchType, scalePatch, metav1.PatchOptions{},
		); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("scale down disabled deployment: %w", err)
		}
	}

	// Compute ephemeral expiresAt once and persist to status BEFORE creating/updating the
	// Deployment so a status-write failure can never repeatedly extend the TTL or churn pods.
	var expiresAt *time.Time
	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecycleEphemeral {
		if cell.Status.ExpiresAt != nil {
			expiresAt = cell.Status.ExpiresAt
		} else {
			t := time.Now().UTC().Add(cell.Spec.Lifecycle.EffectiveTTL())
			expiresAt = &t
			if err := c.patchStatus(ctx, ns, cell.Metadata.Name, expiresAt, false); err != nil {
				return fmt.Errorf("persist initial expiresAt: %w", err)
			}
		}
	}

	expired := expiresAt != nil && !time.Now().UTC().Before(*expiresAt)
	if expired {
		// Ensure a TTL expiry scales down an existing Deployment even if subsequent Service or
		// manifest reconciliation encounters an error.
		scalePatch := []byte(`{"spec":{"replicas":0}}`)
		if _, err := c.client.Resource(deployGVR).Namespace(ns).Patch(
			ctx, saName, types.MergePatchType, scalePatch, metav1.PatchOptions{},
		); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("scale down expired deployment: %w", err)
		}
	}

	plan, err := BuildPlan(&cell, RenderConfig{
		CellImage: c.cellImage,
		Namespace: ns,
		ExpiresAt: expiresAt,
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
	if plan.Service != nil {
		if err := c.apply(ctx, serviceGVR, ns, saName, plan.Service); err != nil {
			return err
		}
	} else {
		_ = c.client.Resource(serviceGVR).Namespace(ns).Delete(ctx, saName, metav1.DeleteOptions{})
	}
	if err := c.apply(ctx, deployGVR, ns, saName, plan.Deployment); err != nil {
		return err
	}

	return c.patchStatus(ctx, ns, cell.Metadata.Name, expiresAt, expired)
}

func (c *Controller) handleDelete(
	ctx context.Context,
	obj *unstructured.Unstructured,
	cell *v1alpha1.Cell,
) error {
	ns := obj.GetNamespace()
	saName := "alcatraz-" + cell.Metadata.Name

	// Scale Deployment down to 0 and fail closed on transient errors so pods stop before
	// deregistration or NetworkPolicy removal.
	scalePatch := []byte(`{"spec":{"replicas":0}}`)
	if dep, err := c.client.Resource(deployGVR).Namespace(ns).Patch(
		ctx, saName, types.MergePatchType, scalePatch, metav1.PatchOptions{},
	); err != nil {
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
			return nil
		}
	}

	// Wait until all non-deregister Cell pods have terminated before starting persistent
	// deregistration or removing the Cell's NetworkPolicy.
	selector := fmt.Sprintf(
		"app.kubernetes.io/name=alcatraz-cell,app.kubernetes.io/instance=%s,app.kubernetes.io/managed-by=warden",
		cell.Metadata.Name,
	)
	podList, err := c.client.Resource(podGVR).Namespace(ns).List(ctx, metav1.ListOptions{
		LabelSelector: selector,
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
			return nil
		}
	}

	if cell.Spec.Lifecycle.EffectiveMode() == v1alpha1.LifecyclePersistent {
		existingJob, err := c.client.Resource(jobGVR).
			Namespace(ns).
			Get(ctx, jobName, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("get deregister job: %w", err)
			}
			job := BuildDeregisterJob(cell, RenderConfig{CellImage: c.cellImage, Namespace: ns})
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
			return nil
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
			return nil
		}
	}

	deleteOrIgnoreNotFound := func(gvr schema.GroupVersionResource, name string, opts metav1.DeleteOptions) error {
		if err := c.client.Resource(gvr).Namespace(ns).Delete(ctx, name, opts); err != nil &&
			!apierrors.IsNotFound(err) {
			return fmt.Errorf("delete %s/%s: %w", gvr.Resource, name, err)
		}
		return nil
	}

	if err := deleteOrIgnoreNotFound(deployGVR, saName, metav1.DeleteOptions{}); err != nil {
		return err
	}
	if err := deleteOrIgnoreNotFound(serviceGVR, saName, metav1.DeleteOptions{}); err != nil {
		return err
	}
	if err := deleteOrIgnoreNotFound(
		netpolGVR,
		saName+"-isolation",
		metav1.DeleteOptions{},
	); err != nil {
		return err
	}
	if err := deleteOrIgnoreNotFound(cmGVR, saName+"-config", metav1.DeleteOptions{}); err != nil {
		return err
	}
	if err := deleteOrIgnoreNotFound(saGVR, saName, metav1.DeleteOptions{}); err != nil {
		return err
	}

	if cell.Spec.Lifecycle.DeleteCredentials && cell.Spec.Overlay.CredentialsRef != nil {
		if err := deleteOrIgnoreNotFound(
			secretGVR,
			cell.Spec.Overlay.CredentialsRef.Name,
			metav1.DeleteOptions{},
		); err != nil {
			return err
		}
	}

	// Delete the completed deregister Job LAST right before releasing the finalizer so a retry on
	// any earlier delete step preserves proof that deregistration already succeeded.
	bg := metav1.DeletePropagationBackground
	if err := deleteOrIgnoreNotFound(jobGVR, saName+"-deregister", metav1.DeleteOptions{
		PropagationPolicy: &bg,
	}); err != nil {
		return err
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

func (c *Controller) apply(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	ns, name string,
	doc map[string]any,
) error {
	data, err := json.Marshal(doc)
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

func (c *Controller) patchStatus(
	ctx context.Context,
	ns, name string,
	expiresAt *time.Time,
	expired bool,
) error {
	now := time.Now().UTC()
	expStatus := "False"
	readyStatus := "True"
	if expired {
		expStatus = "True"
		readyStatus = "False"
	}
	statusObj := map[string]any{
		"conditions": []map[string]any{
			{
				"type":               "Ready",
				"status":             readyStatus,
				"lastTransitionTime": now.Format(time.RFC3339),
			},
			{
				"type":               "Expired",
				"status":             expStatus,
				"lastTransitionTime": now.Format(time.RFC3339),
			},
		},
	}
	if expiresAt != nil {
		statusObj["expiresAt"] = expiresAt.UTC().Format(time.RFC3339)
	}
	patch, _ := json.Marshal(map[string]any{"status": statusObj})
	_, err := c.client.Resource(cellGVR).Namespace(ns).Patch(
		ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}, "status",
	)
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
