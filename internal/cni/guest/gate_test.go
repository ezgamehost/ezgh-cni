package guest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/nft"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

func TestGateTransaction(t *testing.T) {
	cfg := Config{Binding: testBinding()}
	snap := policy.Resolve(policy.State{}, policy.Pod{})
	closed := closedGate(cfg)
	if !strings.Contains(closed, "policy drop") || strings.Contains(closed, "masquerade") || !strings.Contains(closed, `iifname "ezp*" drop`) {
		t.Fatal(closed)
	}
	open, err := rules(cfg, "ezp123456789abc", snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"policy drop", "169.254.0.0/16", "fd65:7a67:6800::/48", cfg.PodIPv4.String(), cfg.PodIPv6.String(), "delete table inet " + policy.Table} {
		if !strings.Contains(open, required) {
			t.Errorf("missing %s in %s", required, open)
		}
	}
	if strings.Contains(open, "masquerade") || strings.Contains(open, "dport 80 accept") {
		t.Fatal(open)
	}
	cfg.PodIdentity = true
	open, err = rules(cfg, "ezp123456789abc", snap)
	if err != nil || !strings.Contains(open, "ip daddr "+ipamd.PIAAddress+" tcp dport 80 accept") {
		t.Fatalf("%s: %v", open, err)
	}
	if _, err := rules(cfg, "other", snap); err == nil {
		t.Fatal("unvalidated interface")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\ncat >> \"$0.out\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := nft.Apply(t.Context(), open); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "nft.out"))
	if string(out) != nft.Script(nft.Table, open) {
		t.Fatal("gate and policy are not a single transaction")
	}
}

func TestProxyReadinessRequiresBothFamilies(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\n[ \"$1 $2 $4 $5\" = 'list chain kube-proxy services' ] && test -f \"$0.$3\"\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer healthy.Close()
	ctx := context.Background()
	for _, family := range []string{"ip", "ip6"} {
		if checkProxy(ctx, healthy.URL) == nil {
			t.Fatalf("ready before %s", family)
		}
		if err := os.WriteFile(filepath.Join(dir, "nft."+family), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkProxy(ctx, healthy.URL); err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewServer(http.RedirectHandler(healthy.URL, http.StatusFound))
	defer bad.Close()
	if checkProxy(ctx, bad.URL) == nil {
		t.Fatal("accepted redirected healthz")
	}
}
