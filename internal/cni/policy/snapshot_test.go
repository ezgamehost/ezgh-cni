package policy

import (
	"encoding/json"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestGuestSnapshotMatchesNode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		policies []networkingv1.NetworkPolicy
	}{
		{"unrestricted", nil},
		{"isolated", []networkingv1.NetworkPolicy{pol("secret-name", sel("app", "web"), []networkingv1.PolicyType{"Ingress", "Egress"}, nil, nil)}},
		{"both", []networkingv1.NetworkPolicy{
			pol("secret-name", sel("app", "web"), nil,
				[]networkingv1.NetworkPolicyIngressRule{{
					From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: sel("team", "ops")}},
					Ports: []networkingv1.NetworkPolicyPort{port(tcp, intstr.FromString("http"), 0)},
				}},
				[]networkingv1.NetworkPolicyEgressRule{{
					To:    []networkingv1.NetworkPolicyPeer{{PodSelector: sel("app", "db")}},
					Ports: []networkingv1.NetworkPolicyPort{port(tcp, intstr.FromString("http"), 0), port(udp, intstr.FromInt32(53), 0)},
				}, {
					To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.240.2.0/24"}}}},
					Ports: []networkingv1.NetworkPolicyPort{port(tcp, intstr.FromInt32(8000), 8100)},
				}}),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := state(tc.policies...)
			s.Local = []Pod{web}
			body, err := json.Marshal(Resolve(s, web))
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"secret-name", "shop", "web", "prom", "http", "10.240.2.20", "10.240.1.5"} {
				if strings.Contains(string(body), secret) {
					t.Fatalf("leaked %q: %s", secret, body)
				}
			}
			var snap Snapshot
			if err := json.Unmarshal(body, &snap); err != nil {
				t.Fatal(err)
			}
			got, err := snap.Compile(vethWeb)
			if err != nil || got != Compile(s) {
				t.Fatalf("%v: %s\nwant:\n%s", err, got, Compile(s))
			}
		})
	}
}

func TestSnapshotRejectsInvalidFields(t *testing.T) {
	var snap Snapshot
	if _, err := snap.Compile("not a veth"); err == nil {
		t.Fatal("accepted invalid veth")
	}
	got, err := snap.Compile(vethWeb)
	if err != nil || strings.Count(got, "jump ") != 2 {
		t.Fatalf("empty snapshot must deny: %v %s", err, got)
	}
	for _, raw := range []string{
		`{"ingress":{"rules":[{"ports":[{"protocol":"bogus","from":1,"to":2}]}]}}`,
		`{"egress":{"rules":[{"ports":[{"protocol":"tcp","from":80,"to":1}]}]}}`,
		`{"ingress":{"rules":[{"addresses":["fe80::1%bad"]}]}}`,
		`{"egress":{"rules":[{"blocks":[{}]}]}}`,
	} {
		var bad Snapshot
		if json.Unmarshal([]byte(raw), &bad) != nil {
			continue
		}
		if _, err := bad.Compile(vethWeb); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
