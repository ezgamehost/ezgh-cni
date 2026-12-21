package guest

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes/fake"
	corelisters "k8s.io/client-go/listers/core/v1"
)

func TestPolicySourceBindsBeforeStatusAndTracksChanges(t *testing.T) {
	b := testBinding()
	n, p, ns := objects(b)
	other := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: b.Namespace, Labels: map[string]string{"app": "unrelated"}},
		Status: v1.PodStatus{PodIPs: []v1.PodIP{{IP: "10.30.0.4"}}}}
	pol := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "private", Namespace: b.Namespace},
		Spec: networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}}}}}}}
	client := fake.NewClientset(n, p, ns, other, pol)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, err := watchCluster(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	changed := s.changes()
	snap, err := s.snapshot(ctx, b, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	if !strings.Contains(string(raw), b.PodIPv4.String()) || !strings.Contains(string(raw), b.PodIPv6.String()) || strings.Contains(string(raw), "10.30.0.4") {
		t.Fatalf("wrong pre-status peers: %s", raw)
	}
	if cached, _ := s.pods.Pods(b.Namespace).Get(b.PodName); cached == nil || cached.Spec.Containers[0].Image != "" || len(cached.Spec.Containers[0].Env) > 0 {
		t.Fatal("held unnecessary Pod spec")
	}
	other.Labels["app"] = "api"
	if _, err := client.CoreV1().Pods(b.Namespace).Update(ctx, other, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case <-ctx.Done():
			t.Fatal("no peer label update")
		case <-changed:
		}
		changed = s.changes()
		snap, err = s.snapshot(ctx, b, false)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ = json.Marshal(snap)
		if strings.Contains(string(raw), "10.30.0.4") {
			break
		}
	}
	if err := client.CoreV1().Nodes().Delete(ctx, b.NodeName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.snapshot(ctx, b, true); !errors.Is(err, errDenied) {
		t.Fatalf("stale binding admitted: %v", err)
	}
}

type noPeerList struct{ corelisters.PodLister }

func (noPeerList) List(labels.Selector) ([]*v1.Pod, error) {
	return nil, errors.New("unexpected peer scan")
}

func TestFreshPolicySupportsGracePeriod(t *testing.T) {
	b := testBinding()
	n, p, ns := objects(b)
	at := metav1.Now()
	p.DeletionTimestamp = &at
	ns.DeletionTimestamp = &at
	client := fake.NewClientset(n, p, ns)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := watchCluster(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	if _, err = s.snapshot(ctx, b, true); err != nil {
		t.Fatal("a reconnect denied the terminating Pod", err)
	}
	p.Status.Phase = v1.PodFailed
	if _, err = client.CoreV1().Pods(b.Namespace).UpdateStatus(ctx, p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.snapshot(ctx, b, true); !errors.Is(err, errDenied) {
		t.Fatalf("terminal Pod retained the lease: %v", err)
	}
}

func TestFreshPolicyRequiresSyncedInputs(t *testing.T) {
	b := testBinding()
	n, p, ns := objects(b)
	client := fake.NewClientset(n, p, ns)
	ctx, cancel := context.WithCancel(t.Context())
	s, err := watchCluster(ctx, client)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	// A stopped watch cannot vouch for new admissions against a stale, open policy.
	s.stop()
	s.pods = noPeerList{s.pods}
	if _, err := s.snapshot(t.Context(), b, true); err != nil {
		t.Fatalf("unselected Pod should require no peer list: %v", err)
	}
	deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny", Namespace: b.Namespace}}
	if _, err := client.NetworkingV1().NetworkPolicies(b.Namespace).Create(t.Context(), deny, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.snapshot(t.Context(), b, true); err == nil {
		t.Fatal("accepted stale policies")
	}
}
