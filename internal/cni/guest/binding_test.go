package guest

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const testProfile = "ksp_123456789abc"

func testBinding() Binding {
	return Binding{
		NodeName: "sbx-a1b2c3d4e5f6", NodeUID: "61ac8b7b-bce2-423f-85af-90ace62635f2",
		Namespace: "work", PodName: "api", PodUID: "54729155-a7ed-496d-8def-ff57211e58a1", Attempt: 1,
		NodeIPv4: netip.MustParseAddr("10.240.1.5"), NodeIPv6: netip.MustParseAddr("fdcc:1:2:1::5"),
		PodIPv4: netip.MustParseAddr("10.240.1.16"), PodIPv6: netip.MustParseAddr("fdcc:1:2:1:c4a4::16"),
	}
}

func objects(b Binding) (*v1.Node, *v1.Pod, *v1.Namespace) {
	ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: b.Namespace, UID: "61ac8b7b-bce2-423f-85af-90ace62635f1"}}
	node := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: b.NodeName, UID: types.UID(b.NodeUID), Labels: map[string]string{nodeLabel: "true"}, Annotations: map[string]string{
		prefix + "admission": "signed-node", prefix + "pod-uid": b.PodUID, prefix + "pod-name": b.PodName, prefix + "namespace": b.Namespace, prefix + "profile": testProfile,
		prefix + "attempt": strconv.FormatInt(b.Attempt, 10), prefix + "node-ipv4": b.NodeIPv4.String(), prefix + "node-ipv6": b.NodeIPv6.String(),
		prefix + "pod-ipv4": b.PodIPv4.String(), prefix + "pod-ipv6": b.PodIPv6.String(),
	}}, Spec: v1.NodeSpec{Unschedulable: true, ProviderID: "ezgh-sandbox://us-west-1/" + strings.Replace(b.NodeName, "-", "_", 1), Taints: []v1.Taint{{Key: taint, Value: "true", Effect: v1.TaintEffectNoSchedule}}}}
	pod := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: b.Namespace, Name: b.PodName, UID: types.UID(b.PodUID), Labels: map[string]string{"app": "api"}, Annotations: map[string]string{prefix + "profile": testProfile, prefix + "namespace-uid": string(ns.UID),
		prefix + "node-uid": b.NodeUID, prefix + "attempt": strconv.FormatInt(b.Attempt, 10),
		prefix + "id": "sbx_" + strings.TrimPrefix(b.NodeName, "sbx-"), prefix + "admission": "signed-pod"}},
		Spec: v1.PodSpec{NodeName: b.NodeName, SchedulerName: "ezgh-sandbox", NodeSelector: map[string]string{nodeLabel: "true"}, Containers: []v1.Container{{Name: "api", Image: "unrelated-spec", Env: []v1.EnvVar{{Name: "RAW", Value: "never-cached"}}}}}}
	return node, pod, ns
}

func TestExactBinding(t *testing.T) {
	b := testBinding()
	n, p, ns := objects(b)
	if !b.valid() || !b.matches(n, p, ns) {
		t.Fatal("bound Pod with no status IP should work")
	}
	p.Status.PodIPs = []v1.PodIP{{IP: b.PodIPv4.String()}, {IP: b.PodIPv6.String()}}
	if !b.matches(n, p, ns) {
		t.Fatal("bound Pod IPs should match")
	}
	for k := range p.Annotations {
		bad := p.DeepCopy()
		delete(bad.Annotations, k)
		if b.matches(n, bad, ns) {
			t.Errorf("missing Pod annotation %s accepted", k)
		}
	}
	for k := range n.Annotations {
		bad := n.DeepCopy()
		delete(bad.Annotations, k)
		if b.matches(bad, p, ns) {
			t.Errorf("missing %s accepted", k)
		}
	}
	for _, change := range []func(*v1.Node, *v1.Pod, *v1.Namespace){
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.UID = "other" },
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.Spec.ProviderID = "ezgh://region/ins_123456789abc" },
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.Labels[nodeLabel] = "false" },
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.Spec.Taints = nil },
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.Spec.Unschedulable = false },
		func(n *v1.Node, _ *v1.Pod, _ *v1.Namespace) { n.Annotations[prefix+"attempt"] = "2" },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Spec.NodeName = "" },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Spec.HostNetwork = true },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Spec.SchedulerName = "default-scheduler" },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Spec.NodeSelector = nil },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Annotations[prefix+"profile"] = "ksp_000000000000" },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Status.Phase = v1.PodFailed },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.Status.PodIPs[0].IP = "10.0.0.9" },
		func(_ *v1.Node, p *v1.Pod, _ *v1.Namespace) { p.UID = "another" },
		func(_ *v1.Node, _ *v1.Pod, ns *v1.Namespace) { ns.UID = "recreated" },
	} {
		n, p, ns := n.DeepCopy(), p.DeepCopy(), ns.DeepCopy()
		change(n, p, ns)
		if b.matches(n, p, ns) {
			t.Errorf("accepted changed binding %v %v", n, p)
		}
	}
}

func TestConfig(t *testing.T) {
	cfg := Config{Binding: testBinding(), Endpoint: "https://example.private.k8s.us-west-1.ezghcompute.com", MTU: 1500, CAFile: "/run/ca", CertFile: "/run/client", KeyFile: "/run/key"}
	raw, _ := json.Marshal(cfg)
	if _, err := parseConfig(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", "{}{}", strings.Replace(string(raw), "https://", "http://", 1), strings.Replace(string(raw), "10.240.1.16", "10.240.1.5", 1), strings.Replace(string(raw), "fdcc:1:2:1::5", "fd65:7a67:6800::254", 1), strings.Replace(string(raw), "1500", "1", 1), strings.Replace(string(raw), "{", `{"other":true,`, 1)} {
		if _, err := parseConfig([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
