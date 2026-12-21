package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// install puts both plugins of the conflist into the CNI directory, executable.
func TestInstallCopiesBoth(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	self, portmap := filepath.Join(src, "self"), filepath.Join(src, "portmap")
	os.WriteFile(self, []byte("vpc-cni"), 0o755)
	os.WriteFile(portmap, []byte("portmap"), 0o755)
	if err := installInto(dir, self, portmap); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"ezgh-vpc-cni": "vpc-cni", "portmap": "portmap"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		st, _ := os.Stat(filepath.Join(dir, name))
		if err != nil || string(b) != want || st.Mode().Perm() != 0o755 {
			t.Fatalf("%s: %q %v %v", name, b, err, st.Mode())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatal(left)
	}
}

func TestGuestModesRequireExplicitCredentials(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "guest.json")
	if err := runGuest([]string{"-config", config}); !os.IsNotExist(err) {
		t.Fatalf("guest config path was ignored: %v", err)
	}
	if err := os.WriteFile(config, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := runGuest([]string{"-config", config}); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("insecure guest configuration: %v", err)
	}
	for _, args := range [][]string{nil, {"-listen", ":9457"}, {"-kubeconfig", "/dev/null"}, {"extra"}} {
		if err := runPolicyServer(args); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("policy-server %q: %v", args, err)
		}
	}
}
