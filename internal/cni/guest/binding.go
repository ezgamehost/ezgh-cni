// Package guest implements single-Pod worker networking. Only the control-plane
// policy server holds cluster read credentials. Guest mode consumes a fixed lease.
package guest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/ezgamehost/ezgh-cni/internal/kit/ids"
)

const (
	nodeLabel = "ezghcloud.com.node-restriction.kubernetes.io/sandbox"
	taint     = "kubernetes.ezghcloud.com/sandbox"
	prefix    = taint + "-"
)

// Binding is fixed for a worker boot, including every container restart.
// Both ends of the policy stream independently validate it.
type Binding struct {
	NodeName  string     `json:"nodeName"`
	NodeUID   string     `json:"nodeUid"`
	Namespace string     `json:"namespace"`
	PodName   string     `json:"podName"`
	PodUID    string     `json:"podUid"`
	Attempt   int64      `json:"attempt"`
	NodeIPv4  netip.Addr `json:"nodeIpv4"`
	NodeIPv6  netip.Addr `json:"nodeIpv6"`
	PodIPv4   netip.Addr `json:"podIpv4"`
	PodIPv6   netip.Addr `json:"podIpv6"`
}

// Config is provided by the guest supervisor on tmpfs. Certificate paths stay
// stable across renewals. No keys or bootstrap tokens are copied into CNI state.
type Config struct {
	Binding
	MTU         int    `json:"mtu"`
	Endpoint    string `json:"endpoint"`
	CAFile      string `json:"caFile"`
	CertFile    string `json:"certFile"`
	KeyFile     string `json:"keyFile"`
	PodIdentity bool   `json:"podIdentity"`
}

func decode(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func parseConfig(raw []byte) (Config, error) {
	var c Config
	if err := decode(raw, &c); err != nil {
		return Config{}, errors.New("invalid guest configuration")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || (u.Port() != "" && u.Port() != "443") ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		!filepath.IsAbs(c.CAFile) || !filepath.IsAbs(c.CertFile) || !filepath.IsAbs(c.KeyFile) ||
		c.MTU < 1280 || c.MTU > 9000 || !c.Binding.valid() {
		return Config{}, errors.New("invalid guest lease, MTU or TLS configuration")
	}
	return c, nil
}

var (
	shared4    = netip.MustParsePrefix("100.64.0.0/10")
	benchmark4 = netip.MustParsePrefix("198.18.0.0/15")
	vpc6       = netip.MustParsePrefix("fd00::/8")
	metadata6  = netip.MustParsePrefix("fd65:7a67:6800::/48")
	platform6  = netip.MustParsePrefix("fd42:4020::/32")
)

func validNode(name string) bool {
	suffix, ok := strings.CutPrefix(name, "sbx-")
	return ok && ids.IsSlug("sbx_"+suffix)
}

func (b Binding) valid() bool {
	valid4 := func(ip netip.Addr) bool {
		return ip.Is4() && (ip.IsPrivate() || shared4.Contains(ip) || benchmark4.Contains(ip))
	}
	valid6 := func(ip netip.Addr) bool {
		return ip.Zone() == "" && vpc6.Contains(ip) && !metadata6.Contains(ip) && !platform6.Contains(ip)
	}
	return validNode(b.NodeName) && ids.IsUUID(b.NodeUID) && ids.IsUUID(b.PodUID) && b.Attempt > 0 &&
		len(validation.IsDNS1123Label(b.Namespace)) == 0 && len(validation.IsDNS1123Subdomain(b.PodName)) == 0 &&
		valid4(b.NodeIPv4) && valid4(b.PodIPv4) && b.NodeIPv4 != b.PodIPv4 &&
		valid6(b.NodeIPv6) && valid6(b.PodIPv6) && b.NodeIPv6 != b.PodIPv6
}

// The protected reservation, never a kubelet's status, supplies the lease.
func (b Binding) matchesNode(n *v1.Node) bool {
	if n == nil || n.DeletionTimestamp != nil || n.Name != b.NodeName || string(n.UID) != b.NodeUID ||
		n.Labels[nodeLabel] != "true" || !n.Spec.Unschedulable || !slices.ContainsFunc(n.Spec.Taints, func(t v1.Taint) bool {
		return t.Key == taint && t.Value == "true" && t.Effect == v1.TaintEffectNoSchedule
	}) {
		return false
	}
	if _, group := n.Labels["kubernetes.ezghcloud.com/node-group"]; group {
		return false
	}
	provider, ok := strings.CutPrefix(n.Spec.ProviderID, "ezgh-sandbox://")
	region, id, _ := strings.Cut(provider, "/")
	if !ok || len(validation.IsDNS1123Label(region)) != 0 || id != "sbx_"+strings.TrimPrefix(b.NodeName, "sbx-") {
		return false
	}
	if r := n.Labels[v1.LabelTopologyRegion]; r != "" && r != region {
		return false
	}
	a := n.Annotations
	profile := a[prefix+"profile"]
	return a[prefix+"admission"] != "" && strings.HasPrefix(profile, "ksp_") && ids.IsSlug(profile) &&
		a[prefix+"pod-uid"] == b.PodUID && a[prefix+"namespace"] == b.Namespace && a[prefix+"pod-name"] == b.PodName &&
		a[prefix+"attempt"] == strconv.FormatInt(b.Attempt, 10) &&
		a[prefix+"node-ipv4"] == b.NodeIPv4.String() && a[prefix+"node-ipv6"] == b.NodeIPv6.String() &&
		a[prefix+"pod-ipv4"] == b.PodIPv4.String() && a[prefix+"pod-ipv6"] == b.PodIPv6.String()
}

func (b Binding) matches(n *v1.Node, p *v1.Pod, ns *v1.Namespace) bool {
	if !b.matchesNode(n) || p == nil || ns == nil || ns.Name != b.Namespace || ns.UID == "" ||
		p.Namespace != b.Namespace || p.Name != b.PodName || string(p.UID) != b.PodUID ||
		p.Spec.HostNetwork || p.Spec.NodeName != b.NodeName || p.Spec.SchedulerName != "ezgh-sandbox" ||
		p.Spec.NodeSelector[nodeLabel] != "true" || p.Annotations[prefix+"profile"] != n.Annotations[prefix+"profile"] ||
		p.Annotations[prefix+"admission"] == "" || p.Annotations[prefix+"node-uid"] != b.NodeUID ||
		p.Annotations[prefix+"id"] != "sbx_"+strings.TrimPrefix(b.NodeName, "sbx-") ||
		p.Annotations[prefix+"attempt"] != n.Annotations[prefix+"attempt"] ||
		p.Annotations[prefix+"namespace-uid"] != string(ns.UID) ||
		p.Status.Phase == v1.PodSucceeded || p.Status.Phase == v1.PodFailed {
		return false
	}
	// During ADD kubelet hasn't published the addresses yet. A later status
	// can confirm the lease but must never replace either of its addresses.
	ips := p.Status.PodIPs
	return (p.Status.PodIP == "" || p.Status.PodIP == b.PodIPv4.String()) && len(ips) <= 2 &&
		(len(ips) == 0 || ips[0].IP == b.PodIPv4.String()) && (len(ips) < 2 || ips[1].IP == b.PodIPv6.String())
}
