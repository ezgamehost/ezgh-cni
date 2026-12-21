package guest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

func TestFramesBoundedAndOrdered(t *testing.T) {
	b := testBinding()
	good := frame{Version: 1, Sequence: 1, Binding: b, Policy: &policy.Snapshot{}}
	for _, tc := range []struct {
		name   string
		modify func(*frame)
	}{
		{"gap", func(f *frame) { f.Sequence = 3 }},
		{"duplicate", func(f *frame) { f.Sequence = 1 }},
		{"uid", func(f *frame) { f.Binding.PodUID = "different" }},
		{"attempt", func(f *frame) { f.Binding.Attempt++ }},
		{"address", func(f *frame) { f.Binding.PodIPv4 = b.NodeIPv4 }},
		{"version", func(f *frame) { f.Version++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			e := json.NewEncoder(&buf)
			_ = e.Encode(good)
			bad := good
			bad.Sequence = 2
			tc.modify(&bad)
			_ = e.Encode(bad)
			stream := stream{scanner: frameScanner(&buf, maxFrame), binding: b, cancel: func() {}}
			if _, err := stream.next(); err != nil {
				t.Fatal(err)
			}
			if _, err := stream.next(); err == nil {
				t.Fatal("accepted bad frame")
			}
		})
	}
	data, _ := json.Marshal(good)
	for _, raw := range []string{string(data), string(data[:len(data)-1]) + "\n", "{}\n", strings.Repeat("x", 1024) + "\n"} {
		s := stream{scanner: frameScanner(strings.NewReader(raw), 1024), binding: b, cancel: func() {}}
		if _, err := s.next(); !errors.Is(err, errSync) {
			t.Fatalf("accepted partial, invalid or oversized frame: %v", err)
		}
	}
	// An over-budget policy must explicitly close a previously open attachment.
	data, more := encodeFrame(good, len(data))
	if more {
		t.Fatal("continued after unrepresentable update")
	}
	s := stream{scanner: frameScanner(bytes.NewReader(data), maxFrame), binding: b, cancel: func() {}}
	if _, err := s.next(); !errors.Is(err, errDenied) {
		t.Fatalf("oversized snapshot was treated as transport loss: %v", err)
	}
	good.Policy = nil
	data, _ = encodeFrame(good, maxFrame)
	s = stream{scanner: frameScanner(bytes.NewReader(data), maxFrame), binding: b, cancel: func() {}}
	if _, err := s.next(); !errors.Is(err, errSync) {
		t.Fatal("keepalive before first snapshot")
	}
}

func testTLS(t *testing.T, b Binding) (Config, string, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		Subject: pkix.Name{CommonName: "test cluster"}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Binding: b, CAFile: write("ca", "CERTIFICATE", der), Endpoint: "https://private.test", MTU: 1500}
	leaf := func(name string, cert *x509.Certificate) (string, string) {
		k := key()
		cert.NotBefore, cert.NotAfter = ca.NotBefore, ca.NotAfter
		cert.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		d, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return write(name+".crt", "CERTIFICATE", der), write(name+".key", "EC PRIVATE KEY", d)
	}
	cfg.CertFile, cfg.KeyFile = leaf("node", &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "system:node:" + b.NodeName, Organization: []string{"system:nodes"}}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	cert, keyFile := leaf("server", &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: []string{"private.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return cfg, cert, keyFile
}

func TestMutualTLSStream(t *testing.T) {
	b := testBinding()
	cfg, cert, key := testTLS(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	n, p, ns := objects(b)
	client := fake.NewClientset(n, p, ns)
	s, err := watchCluster(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	handler := &policyServer{source: s}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The transport is loopback only in this test. The real server requires
		// the node's routed source address independently of TLS.
		r.RemoteAddr = net.JoinHostPort(b.NodeIPv4.String(), "1234")
		handler.ServeHTTP(w, r)
	})
	serverConfig, err := serverTLS(cfg.CAFile, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, h) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	tr, err := clientTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "private.test:9457" {
			return nil, fmt.Errorf("unexpected address %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
	connect := func(b Binding) (*stream, error) { return subscribe(ctx, cfg.Endpoint, b, tr) }
	wrong := b
	wrong.NodeUID = "11111111-1111-1111-1111-111111111111"
	if st, err := connect(wrong); err == nil {
		st.close()
		t.Fatal("wrong Node UID accepted")
	}
	st, err := connect(b)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	first, err := st.next()
	if err != nil {
		t.Fatal(err)
	}
	table, err := first.Compile("ezp123456789abc")
	if err != nil || strings.Contains(table, "jump") {
		t.Fatalf("initial snapshot: %s %v", table, err)
	}
	deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny", Namespace: b.Namespace}}
	if _, err := client.NetworkingV1().NetworkPolicies(b.Namespace).Create(ctx, deny, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	next, err := st.next()
	if err != nil {
		t.Fatal(err)
	}
	table, err = next.Compile("ezp123456789abc")
	if err != nil || !strings.Contains(table, "jump in_") {
		t.Fatalf("updated snapshot: %s %v", table, err)
	}
	if err := client.CoreV1().Pods(b.Namespace).Delete(ctx, b.PodName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.next(); !errors.Is(err, errDenied) {
		t.Fatalf("missing explicit binding revocation after deletion: %v", err)
	}
}

func TestAuthenticatedPeer(t *testing.T) {
	b := testBinding()
	cert := &x509.Certificate{NotAfter: time.Now().Add(time.Minute), Subject: pkix.Name{CommonName: "system:node:" + b.NodeName, Organization: []string{"system:nodes"}}}
	r := httptest.NewRequest("POST", "https://private.test", nil)
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	r.RemoteAddr = b.NodeIPv4.String() + ":1234"
	if !authenticated(r, b) {
		t.Fatal("valid worker denied")
	}
	for _, tc := range []func(){
		func() { cert.Subject.CommonName = "system:node:sbx-123456789abc" },
		func() { cert.Subject.Organization = []string{"system:masters"} },
		func() {
			r.RemoteAddr = b.PodIPv4.String() + ":1234"
			r.Header.Set("X-Forwarded-For", b.NodeIPv4.String())
		},
		func() { cert.NotAfter = time.Now().Add(-time.Hour) },
		func() { r.TLS.VerifiedChains = nil },
		func() { r.TLS = nil },
	} {
		old, peer, tlsState := *cert, r.RemoteAddr, *r.TLS
		tc()
		if authenticated(r, b) {
			t.Fatal("unauthorized client accepted")
		}
		*cert, r.RemoteAddr, r.TLS = old, peer, &tlsState
	}
}

func TestCertificateFilesReloadOnHandshake(t *testing.T) {
	cfg, cert, key := testTLS(t, testBinding())
	client, err := clientTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server, err := serverTLS(cfg.CAFile, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	next, nextCert, nextKey := testTLS(t, cfg.Binding)
	for _, pair := range []struct {
		name, cert, key, nextCert, nextKey string
		load                               func() (*tls.Certificate, error)
	}{
		{"guest", cfg.CertFile, cfg.KeyFile, next.CertFile, next.KeyFile, func() (*tls.Certificate, error) { return client.TLSClientConfig.GetClientCertificate(nil) }},
		{"member", cert, key, nextCert, nextKey, func() (*tls.Certificate, error) { return server.GetCertificate(nil) }},
	} {
		t.Run(pair.name, func(t *testing.T) {
			first, err := pair.load()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(pair.nextCert, pair.cert); err != nil {
				t.Fatal(err)
			}
			if _, err := pair.load(); err == nil {
				t.Fatal("accepted mismatched key during rotation")
			}
			if err := os.Rename(pair.nextKey, pair.key); err != nil {
				t.Fatal(err)
			}
			second, err := pair.load()
			if err != nil || bytes.Equal(first.Certificate[0], second.Certificate[0]) {
				t.Fatalf("did not pick up new certificate: %v", err)
			}
		})
	}
}
