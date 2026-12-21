package guest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"time"

	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/nft"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

const healthURL = "http://127.0.0.1:10256/healthz"

// A fresh kube-proxy can answer health checks before its Service and
// EndpointSlice informers sync. In nftables mode the two dispatch chains
// appear only once the corresponding initial transactions have succeeded.
func checkProxy(parent context.Context, health string) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, health, nil)
	if err != nil {
		return err
	}
	t := &http.Transport{DisableKeepAlives: true}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return errors.New("kube-proxy is unavailable")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("kube-proxy is not healthy")
	}
	for _, fam := range []string{"ip", "ip6"} {
		if err := exec.CommandContext(ctx, "nft", "list", "chain", fam, "kube-proxy", "services").Run(); err != nil {
			return fmt.Errorf("kube-proxy %s service rules are not ready", fam)
		}
	}
	return nil
}

// A cordon does not disable kube-proxy's NodePorts. Filter the original
// Node destinations after conntrack and before Service DNAT, in both gate
// states. The host restricts inbound kubelet access to authorized callers.
func nodeGuard(c Config) string {
	return fmt.Sprintf(`	chain node_services {
		type filter hook prerouting priority -110; policy accept;
		ct state established,related accept
		iifname != "ezp*" tcp dport 10250 accept
		ip daddr %s meta l4proto { tcp, udp, sctp } drop
		ip6 daddr %s meta l4proto { tcp, udp, sctp } drop
	}
`, c.NodeIPv4, c.NodeIPv6)
}

// The only forwarded traffic in this VM belongs to the Pod. Keep both local
// and forwarded traffic closed, even established flows, until initial sync.
func closedGate(c Config) string {
	return `table inet ezgh_cni {
` + nodeGuard(c) + `	chain input {
		type filter hook input priority -10; policy accept;
		iifname "ezp*" drop
		ip daddr 169.254.170.23 drop
	}
	chain output {
		type filter hook output priority -10; policy accept;
		oifname "ezp*" drop
	}
	chain forward {
		type filter hook forward priority -10; policy drop;
	}
}
`
}

// rules is passed to nft.Apply. Opening the one assigned veth and replacing the
// complete policy table are a single kernel transaction. Forward runs after
// Service DNAT and before NetworkPolicy. Local Pod traffic may only answer Node
// probes, use neighbour discovery or contact the optional Pod Identity helper.
// The host independently enforces lease ownership and external egress. No SNAT.
func rules(c Config, veth string, snap policy.Snapshot) (string, error) {
	rs, err := snap.Compile(veth)
	if err != nil {
		return "", err
	}
	identity := ""
	if c.PodIdentity {
		identity = fmt.Sprintf("\t\tiifname %q ip saddr %s ip daddr %s tcp dport 80 accept\n", veth, c.PodIPv4, ipamd.PIAAddress)
	}
	gate := fmt.Sprintf(`table inet ezgh_cni {
`+nodeGuard(c)+`	chain input {
		type filter hook input priority -10; policy accept;
%[4]s		ip daddr 169.254.170.23 drop
		iifname %[1]q ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
		iifname "ezp*" ip daddr 169.254.0.0/16 drop
		iifname "ezp*" ip6 daddr fd65:7a67:6800::/48 drop
		iifname %[1]q ip saddr %[2]s ct state established,related accept
		iifname %[1]q ip6 saddr %[3]s ct state established,related accept
		iifname "ezp*" drop
	}
	chain output {
		type filter hook output priority -10; policy accept;
		oifname %[1]q accept
		oifname "ezp*" drop
	}
	chain from_pod {
		iifname %[1]q ip saddr %[2]s return
		iifname %[1]q ip6 saddr %[3]s return
		drop
	}
	chain to_pod {
		oifname %[1]q ip daddr %[2]s return
		oifname %[1]q ip6 daddr %[3]s return
		drop
	}
	chain forward {
		type filter hook forward priority -10; policy drop;
		ip daddr { 169.254.0.0/16, 127.0.0.0/8 } drop
		ip6 daddr { fd65:7a67:6800::/48, fd42:4020::/32 } drop
		ip6 daddr != fd00::/8 drop
		iifname "ezp*" jump from_pod
		oifname "ezp*" jump to_pod
		iifname %[1]q accept
		oifname %[1]q accept
	}
}
`, veth, c.PodIPv4, c.PodIPv6, identity)
	return gate + nft.Script(policy.Table, rs), nil
}
