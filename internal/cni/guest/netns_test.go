//go:build netns && linux

package guest

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ezgamehost/ezgh-cni/internal/cni/cnitest"
	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/nft"
	"github.com/ezgamehost/ezgh-cni/internal/cni/plugin"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

// Verify the actual Linux hooks and routes in private throwaway namespaces.
// No external network or cluster is involved.
func TestGuestGateKernel(t *testing.T) {
	cfg := Config{Binding: testBinding(), MTU: 1500}
	n := newGuestNode(t, cfg)
	pod := cnitest.NS(t)
	veth := plugin.VethName("sandbox", "eth0")
	set := func(rs string) {
		t.Helper()
		cnitest.Do(t, n.NS, func() error {
			if err := nft.Apply(t.Context(), rs); err != nil {
				return err
			}
			if installed(t.Context(), veth) != (rs != closedGate(cfg)) {
				return fmt.Errorf("incorrect guest table state after apply")
			}
			return nil
		})
	}
	set(closedGate(cfg))
	cnitest.Do(t, n.NS, func() error {
		_, err := plugin.Wire(pod.Path(), "sandbox", "eth0", ipamd.AddResponse{IPv4: cfg.PodIPv4, IPv6: cfg.PodIPv6, MTU: cfg.MTU})
		return err
	})
	cnitest.WaitUp(t, pod, "eth0")
	cnitest.WaitUp(t, n.NS, veth)
	cnitest.Do(t, n.NS, func() error {
		return plugin.Check("sandbox", "eth0", []netip.Addr{cfg.PodIPv4, cfg.PodIPv6})
	})
	connect := func(from ns.NetNS, address string, allow bool) {
		t.Helper()
		wait := 400 * time.Millisecond
		if allow {
			wait = 4 * time.Second
		}
		c, err := cnitest.Dial(from, address, wait)
		if c != nil {
			c.Close()
		}
		if (err == nil) != allow {
			t.Fatalf("connect %s from %s: %v, expected allow=%t\n%s", address, cnitest.Name(from), err, allow, cnitest.Sh(t, n.NS, "nft list ruleset; ip -6 neigh"))
		}
	}
	target := policy.Pod{Name: cfg.PodName, Namespace: cfg.Namespace, IPs: []netip.Addr{cfg.PodIPv4, cfg.PodIPv6}}
	install := func(policies ...networkingv1.NetworkPolicy) {
		t.Helper()
		snap := policy.Resolve(policy.State{Policies: policies}, target)
		rs, err := rules(cfg, veth, snap)
		if err != nil {
			t.Fatal(err)
		}
		set(rs)
	}
	var peers []<-chan net.Addr
	dest := []string{net.JoinHostPort(cnitest.VPCPeer4, "8080"), net.JoinHostPort(cnitest.VPCPeer6, "8080")}
	local := []string{net.JoinHostPort(cfg.PodIPv4.String(), "8080"), net.JoinHostPort(cfg.PodIPv6.String(), "8080")}
	for i := range dest {
		peers = append(peers, cnitest.Listen(t, n.VPC, dest[i]))
		cnitest.Listen(t, pod, local[i])
		connect(pod, dest[i], false)
		connect(n.VPC, local[i], false)
	}
	deny := networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: cfg.Namespace},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Ingress", "Egress"}}}
	install(deny)
	for i := range dest {
		connect(pod, dest[i], false)
		connect(n.VPC, local[i], false)
		connect(n.NS, local[i], true) // kubelet probes stay local
	}
	install()
	for i := range dest {
		connect(pod, dest[i], true)
		if seen := (<-peers[i]).(*net.TCPAddr).IP.String(); seen != target.IPs[i].String() {
			t.Fatalf("VPC saw %s", seen)
		}
		connect(n.VPC, local[i], true)
	}
	cnitest.Sh(t, n.NS, `ip addr add 169.254.170.23/32 dev lo
nft -f - <<'EOF'
table ip svc {
	chain pre {
		type nat hook prerouting priority dstnat;
		ip daddr 10.100.0.50 tcp dport 80 dnat to 169.254.169.254:80
		ip daddr 10.100.0.51 tcp dport 80 dnat to 10.240.2.10:8080
		ip daddr 10.240.1.5 tcp dport 30001 dnat to 10.240.1.16:8080
	}
}
table ip6 svc {
	chain pre {
		type nat hook prerouting priority dstnat;
		ip6 daddr fdcc:100::51 tcp dport 80 dnat to [fdcc:1:2:2::10]:8080
		ip6 daddr fdcc:1:2:1::5 tcp dport 30001 dnat to [fdcc:1:2:1:c4a4::16]:8080
	}
}
EOF`)
	cnitest.Listen(t, n.NS, ipamd.PIAAddress+":80")
	cnitest.Listen(t, n.NS, cfg.NodeIPv4.String()+":10250")
	connect(pod, ipamd.PIAAddress+":80", false)
	cfg.PodIdentity = true
	install()
	connect(pod, ipamd.PIAAddress+":80", true)
	connect(pod, cfg.NodeIPv4.String()+":10250", false)
	for _, a := range []string{"169.254.169.254:80", "[fd65:7a67:6800::254]:80"} {
		cnitest.Listen(t, n.VPC, a)
		connect(pod, a, false)
	}
	connect(pod, "10.100.0.50:80", false)
	for _, svc := range []string{"10.100.0.51:80", "[fdcc:100::51]:80"} {
		connect(pod, svc, true)
		install(deny)
		connect(pod, svc, false)
		install()
	}
	cnitest.Listen(t, n.VPC, cnitest.Inet4+":8080")
	cnitest.Listen(t, n.VPC, "["+cnitest.Inet6+"]:8080")
	connect(pod, cnitest.Inet4+":8080", true)
	connect(pod, "["+cnitest.Inet6+"]:8080", false)
	connect(n.VPC, cfg.NodeIPv4.String()+":10250", true)
	connect(n.VPC, cfg.NodeIPv4.String()+":30001", false)
	connect(n.VPC, "["+cfg.NodeIPv6.String()+"]:30001", false)
	if out := cnitest.Sh(t, n.NS, "nft list table inet ezgh_cni"); strings.Contains(out, "masquerade") {
		t.Fatal(out)
	}
	set(closedGate(cfg))
	connect(pod, ipamd.PIAAddress+":80", false)
	connect(n.VPC, local[0], false)
}

// newGuestNode mirrors the worker's single uplink, host routes and link-local
// gateways. The Node and Pod each have their own routed pair. The two fe80::1
// next hops are on different links.
func newGuestNode(t *testing.T, c Config) *cnitest.Node {
	t.Helper()
	n := &cnitest.Node{NS: cnitest.NS(t), VPC: cnitest.NS(t)}
	cnitest.Sh(t, n.NS, fmt.Sprintf(`
ip link add eth0 address 06:73:62:78:00:01 mtu 1500 type veth peer name tap netns %s
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.eth0.accept_ra=0
sysctl -qw net.ipv4.conf.eth0.arp_announce=2 net.ipv4.conf.eth0.arp_ignore=1
ip link set eth0 up
ip addr add %[2]s/32 dev eth0
ip -6 addr add %[3]s/128 dev eth0 nodad
ip route add default via 169.254.0.1 dev eth0 onlink src %[2]s
ip -6 route add default via fe80::1 dev eth0 onlink src %[3]s`, cnitest.Name(n.VPC), c.NodeIPv4, c.NodeIPv6))
	cnitest.Sh(t, n.VPC, fmt.Sprintf(`
ip link set tap up
ip addr add 169.254.0.1/32 dev tap
ip -6 addr add fe80::1/64 dev tap nodad
for a in 10.240.2.10 169.254.169.254 198.51.100.7; do ip addr add $a/32 dev lo; done
for a in fdcc:1:2:2::10 fd65:7a67:6800::254 2001:db8:ffff::7; do ip -6 addr add $a/128 dev lo nodad; done
for a in %s %s; do
  ip route add $a/32 dev tap src 10.240.2.10
  ip neigh replace $a dev tap lladdr 06:73:62:78:00:01 nud permanent
done
for a in %s %s; do
  ip -6 route add $a/128 dev tap src fdcc:1:2:2::10
  ip -6 neigh replace $a dev tap lladdr 06:73:62:78:00:01 nud permanent
done`, c.NodeIPv4, c.PodIPv4, c.NodeIPv6, c.PodIPv6))
	cnitest.WaitUp(t, n.NS, "eth0")
	cnitest.WaitUp(t, n.VPC, "tap")
	return n
}
