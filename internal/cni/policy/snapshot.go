package policy

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"

	networkingv1 "k8s.io/api/networking/v1"
)

// Snapshot describes one Pod's effective policy. No Kubernetes objects, Pod
// metadata, label selectors, interface names or nft commands cross this boundary.
// The zero value denies both directions. An open direction must be explicit.
type Snapshot struct {
	Ingress direction `json:"ingress"`
	Egress  direction `json:"egress"`
}

type direction struct {
	Open  bool    `json:"open"`
	Rules []grant `json:"rules"`
}

type grant struct {
	AnyPeer   bool         `json:"anyPeer"`
	Addresses []netip.Addr `json:"addresses"`
	Blocks    []block      `json:"blocks"`
	AnyPort   bool         `json:"anyPort"`
	Ports     []portRange  `json:"ports"`
	Endpoints []endpoint   `json:"endpoints"` // named egress ports resolved per destination
}

type block struct {
	CIDR   netip.Prefix   `json:"cidr"`
	Except []netip.Prefix `json:"except"`
}

type endpoint struct {
	Address  netip.Addr `json:"address"`
	Protocol string     `json:"protocol"`
	Port     int32      `json:"port"`
}

func sortedPolicies(s State) []networkingv1.NetworkPolicy {
	pols := slices.Clone(s.Policies)
	slices.SortFunc(pols, func(a, b networkingv1.NetworkPolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	return pols
}

// Resolve runs on the control plane, using exactly the selectors and port
// resolution of the ordinary node compiler. Only matching grants leave it.
func Resolve(s State, target Pod) Snapshot {
	c := compiler{s: s}
	snap := Snapshot{Ingress: direction{Open: true}, Egress: direction{Open: true}}
	for _, pol := range sortedPolicies(s) {
		in, out := isolates(&pol, target)
		if in {
			snap.Ingress.Open = false
			for _, rule := range pol.Spec.Ingress {
				g, named := c.resolve(pol.Namespace, rule.From, rule.Ports, "saddr")
				for _, p := range named {
					g.Ports = append(g.Ports, namedPort(target, p)...)
				}
				if g.AnyPort || len(g.Ports) > 0 {
					snap.Ingress.Rules = append(snap.Ingress.Rules, g)
				}
			}
		}
		if out {
			snap.Egress.Open = false
			for _, rule := range pol.Spec.Egress {
				g, _ := c.resolve(pol.Namespace, rule.To, rule.Ports, "daddr")
				snap.Egress.Rules = append(snap.Egress.Rules, g)
			}
		}
	}
	return snap
}

var vethName = regexp.MustCompile(`^ezp[0-9a-f]{12}$`)

// Compile renders a received snapshot for the locally owned interface. Never
// interpolate unvalidated data from the network into an nft transaction.
func (s Snapshot) Compile(veth string) (string, error) {
	if !vethName.MatchString(veth) || !s.Ingress.valid(true) || !s.Egress.valid(false) {
		return "", errors.New("invalid single-Pod policy")
	}
	var c compiler
	p := chains{veth: veth, isoIn: !s.Ingress.Open, isoOut: !s.Egress.Open}
	for i, g := range s.Ingress.Rules {
		p.in = append(p.in, c.render(fmt.Sprintf("p0_in%d", i), "saddr", g).lines(nil)...)
	}
	for i, g := range s.Egress.Rules {
		p.out = append(p.out, c.render(fmt.Sprintf("p0_out%d", i), "daddr", g).lines(nil)...)
	}
	return c.table([]chains{p}), nil
}

func (d direction) valid(ingress bool) bool {
	validAddr := func(a netip.Addr) bool { return a.IsValid() && a.Zone() == "" && !a.Is4In6() }
	validProto := func(p string) bool { return p == "tcp" || p == "udp" || p == "sctp" }
	for _, g := range d.Rules {
		if d.Open || (ingress && len(g.Endpoints) > 0) || (g.AnyPeer && (len(g.Addresses) > 0 || len(g.Blocks) > 0)) ||
			(g.AnyPort && (len(g.Ports) > 0 || len(g.Endpoints) > 0)) {
			return false
		}
		for _, a := range g.Addresses {
			if !validAddr(a) {
				return false
			}
		}
		for _, b := range g.Blocks {
			if !b.CIDR.IsValid() || !validAddr(b.CIDR.Addr()) || b.CIDR != b.CIDR.Masked() {
				return false
			}
			for _, x := range b.Except {
				if !x.IsValid() || !b.CIDR.Contains(x.Addr()) || x.Bits() <= b.CIDR.Bits() || x != x.Masked() {
					return false
				}
			}
		}
		for _, p := range g.Ports {
			if !validProto(p.Protocol) || p.From < 0 || p.To < p.From || p.To > 65535 || (p.From == 0 && p.To != 65535) {
				return false
			}
		}
		for _, e := range g.Endpoints {
			if !validAddr(e.Address) || !validProto(e.Protocol) || e.Port < 1 || e.Port > 65535 {
				return false
			}
		}
	}
	return true
}
