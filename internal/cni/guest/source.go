package guest

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	v1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

var (
	errDenied = errors.New("worker binding refused")
	errSync   = errors.New("policy watch not synchronized")
)

// source is shared by every stream on a control-plane member. Clients subscribe
// to change notifications, never directly to Kubernetes objects or informers.
type source struct {
	kube       kubernetes.Interface
	nodes      corelisters.NodeLister
	pods       corelisters.PodLister
	namespaces corelisters.NamespaceLister
	policies   networkinglisters.NetworkPolicyLister
	stop       func()
	mu         sync.Mutex
	next       chan struct{}
}

func watchCluster(parent context.Context, kube kubernetes.Interface) (*source, error) {
	ctx, cancel := context.WithCancel(parent)
	f := informers.NewSharedInformerFactoryWithOptions(kube, 0, informers.WithTransform(trim))
	core := f.Core().V1()
	nodes, pods, nss, pols := core.Nodes(), core.Pods(), core.Namespaces(), f.Networking().V1().NetworkPolicies()
	s := &source{kube: kube, nodes: nodes.Lister(), pods: pods.Lister(), namespaces: nss.Lister(), policies: pols.Lister(),
		next: make(chan struct{}), stop: func() { cancel(); f.Shutdown() }}
	kick := make(chan struct{}, 1)
	poke := func(any) {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	h := cache.ResourceEventHandlerFuncs{AddFunc: poke, DeleteFunc: poke, UpdateFunc: func(old, next any) {
		if policy.Changed(old, next) {
			poke(next)
		}
	}}
	var synced []cache.InformerSynced
	for _, i := range []cache.SharedIndexInformer{nodes.Informer(), pods.Informer(), nss.Informer(), pols.Informer()} {
		if _, err := i.AddEventHandler(h); err != nil {
			s.stop()
			return nil, err
		}
		synced = append(synced, i.HasSynced)
	}
	f.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), synced...) {
		s.stop()
		return nil, ctx.Err()
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			s.mu.Lock()
			close(s.next)
			s.next = make(chan struct{})
			s.mu.Unlock()
		}
	}()
	return s, nil
}

// Subscribe before reading the snapshot so an event during compilation isn't lost.
func (s *source) changes() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// Keep the standard policy projection and just enough extra metadata to verify
// the reservation. In particular no images, commands, env or volume references.
func trim(obj any) (any, error) {
	if n, ok := obj.(*v1.Node); ok {
		meta := metav1.ObjectMeta{Name: n.Name, UID: n.UID, ResourceVersion: n.ResourceVersion, DeletionTimestamp: n.DeletionTimestamp,
			Labels: map[string]string{}, Annotations: map[string]string{}}
		for k, v := range n.Annotations {
			if strings.HasPrefix(k, prefix) {
				meta.Annotations[k] = v
			}
		}
		for _, k := range []string{nodeLabel, v1.LabelTopologyRegion, "kubernetes.ezghcloud.com/node-group"} {
			if v, ok := n.Labels[k]; ok {
				meta.Labels[k] = v
			}
		}
		return &v1.Node{ObjectMeta: meta, Spec: v1.NodeSpec{ProviderID: n.Spec.ProviderID, Unschedulable: n.Spec.Unschedulable, Taints: n.Spec.Taints}}, nil
	}
	small, err := policy.Trim(obj)
	if err != nil {
		return nil, err
	}
	switch o := obj.(type) {
	case *v1.Pod:
		p := small.(*v1.Pod)
		p.UID, p.DeletionTimestamp = o.UID, o.DeletionTimestamp
		p.Spec.SchedulerName = o.Spec.SchedulerName
		p.Spec.NodeSelector = map[string]string{nodeLabel: o.Spec.NodeSelector[nodeLabel]}
		p.Status.PodIP = o.Status.PodIP
		p.Annotations = map[string]string{}
		for _, field := range []string{"profile", "namespace-uid", "admission", "node-uid", "id", "attempt"} {
			if v, ok := o.Annotations[prefix+field]; ok {
				p.Annotations[prefix+field] = v
			}
		}
	case *v1.Namespace:
		small.(*v1.Namespace).UID = o.UID
	case *networkingv1.NetworkPolicy:
		small.(*networkingv1.NetworkPolicy).UID = o.UID
	}
	return small, nil
}

// On each new connection check the binding live. In addition, require the
// watched target and policies to agree with fresh API reads. An informer that
// once synced and then fell behind must not boot a Pod without an existing deny.
func (s *source) confirm(ctx context.Context, b Binding, target *v1.Pod, namespace *v1.Namespace, pols []*networkingv1.NetworkPolicy) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	core := s.kube.CoreV1()
	n, err := core.Nodes().Get(ctx, b.NodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) || (err == nil && !b.matchesNode(n)) {
		return errDenied
	}
	if err != nil {
		return errSync
	}
	// Do not follow a guest-supplied Pod/namespace reference until the protected
	// Node has confirmed it belongs to this connection.
	p, err := core.Pods(b.Namespace).Get(ctx, b.PodName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return errDenied
	}
	if err != nil {
		return errSync
	}
	ns, err := core.Namespaces().Get(ctx, b.Namespace, metav1.GetOptions{})
	if err != nil {
		return errSync
	}
	// A policy stream may reconnect during preStop and connection drain.
	// Deletion intent does not end the lease. Apply the same identity and
	// terminal-phase checks as on every update to an established stream.
	if !b.matches(n, p, ns) {
		return errDenied
	}
	live, _ := trim(p)
	liveNamespace, _ := trim(ns)
	if policy.Changed(live, target) || policy.Changed(liveNamespace, namespace) {
		return errSync
	}
	list, err := s.kube.NetworkingV1().NetworkPolicies(b.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil || len(pols) != len(list.Items) {
		return errSync
	}
	byName := make(map[string]*networkingv1.NetworkPolicy, len(pols))
	for _, pol := range pols {
		byName[pol.Name] = pol
	}
	for i := range list.Items {
		pol := &list.Items[i]
		got := byName[pol.Name]
		if got == nil || got.UID != pol.UID || got.ResourceVersion != pol.ResourceVersion {
			return errSync
		}
	}
	return nil
}

func (s *source) snapshot(ctx context.Context, b Binding, fresh bool) (policy.Snapshot, error) {
	var none policy.Snapshot
	node, err := s.nodes.Get(b.NodeName)
	if err != nil || !b.matchesNode(node) {
		return none, errDenied
	}
	ns, err := s.namespaces.Get(b.Namespace)
	if err != nil {
		return none, errSync
	}
	pod, err := s.pods.Pods(b.Namespace).Get(b.PodName)
	if err != nil || !b.matches(node, pod, ns) {
		return none, errDenied
	}
	pols, err := s.policies.NetworkPolicies(b.Namespace).List(labels.Everything())
	if err != nil {
		return none, errSync
	}
	if fresh {
		if err := s.confirm(ctx, b, pod, ns, pols); err != nil {
			return none, err
		}
	}
	target := policy.FromPod(pod)
	target.IPs = []netip.Addr{b.PodIPv4, b.PodIPv6}
	var state policy.State
	for _, pol := range pols {
		state.Policies = append(state.Policies, *pol)
	}
	// Every stream receives the same coalesced notification. Only a selected
	// Pod needs to enumerate peers. Still validate the binding and live policy
	// list above, even when the cached policy list is empty.
	if !policy.Targeted(state.Policies, target) {
		return policy.Resolve(policy.State{}, target), nil
	}
	nss, err := s.namespaces.List(labels.Everything())
	if err != nil {
		return none, errSync
	}
	all, err := s.pods.List(labels.Everything())
	if err != nil {
		return none, errSync
	}
	state.All = make([]policy.Pod, 1, len(all)+1)
	state.All[0] = target
	state.Namespaces = make(map[string]map[string]string, len(nss))
	for _, n := range nss {
		state.Namespaces[n.Name] = n.Labels
	}
	for _, p := range all {
		if (p.Namespace == b.Namespace && p.Name == b.PodName) || p.Spec.HostNetwork || p.Status.Phase == v1.PodSucceeded || p.Status.Phase == v1.PodFailed {
			continue
		}
		if _, ok := state.Namespaces[p.Namespace]; !ok {
			continue
		}
		state.All = append(state.All, policy.FromPod(p))
	}
	return policy.Resolve(state, target), nil
}
