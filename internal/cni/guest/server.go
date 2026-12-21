package guest

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
	"github.com/ezgamehost/ezgh-cni/internal/kit/httpapi"
)

func serverTLS(ca, cert, key string) (*tls.Config, error) {
	pool, err := roots(ca)
	if err != nil {
		return nil, err
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			leaf, err := tls.LoadX509KeyPair(cert, key)
			return &leaf, err
		}}, nil
}

// RunPolicyServer runs on a control-plane member only. The read-only
// kubeconfig and the serving private key never leave the member.
func RunPolicyServer(ctx context.Context, kube kubernetes.Interface, listen, ca, cert, key string, log *slog.Logger) error {
	config, err := serverTLS(ca, cert, key)
	if err != nil {
		return err
	}
	s, err := watchCluster(ctx, kube)
	if err != nil {
		return err
	}
	defer s.stop()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("POST "+streamPath, &policyServer{source: s})
	log.Info("serving single-Pod policy", "address", ln.Addr().String())
	return serve(ctx, tls.NewListener(ln, config), httpapi.AccessLog(log, mux))
}

// Both the guest Unix socket and the member TLS listener have bounded drain.
// Cancel open policy streams on termination so clients reconnect immediately.
func serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(drain); err != nil {
			_ = srv.Close()
			return err
		}
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

type policyServer struct {
	source *source
	// A disconnected client may reconnect before its old stream notices.
	// Bound work per authenticated guest even if it never reads a response.
	mu     sync.Mutex
	active map[string]int
}

func authenticated(r *http.Request, b Binding) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && (peer.Addr().Unmap() == b.NodeIPv4 || peer.Addr() == b.NodeIPv6) &&
		time.Now().Before(leaf.NotAfter) && validNode(b.NodeName) && leaf.Subject.CommonName == "system:node:"+b.NodeName &&
		slices.Equal(leaf.Subject.Organization, []string{"system:nodes"})
}

// A binding revocation or a policy too large to deliver must close the gate.
// A silent EOF would be indistinguishable from a transient network outage.
func encodeFrame(f frame, limit int) ([]byte, bool) {
	data, err := json.Marshal(f)
	if err != nil || len(data) >= limit {
		f.Policy, f.Closed = nil, true
		data, _ = json.Marshal(f)
	}
	return append(data, '\n'), !f.Closed
}

func (s *policyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var b Binding
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || decode(raw, &b) != nil || !b.valid() || !authenticated(r, b) {
		httpapi.WriteError(w, httpapi.AccessDenied("read this worker's policy", false))
		return
	}
	s.mu.Lock()
	if s.active == nil {
		s.active = make(map[string]int)
	}
	if s.active[b.NodeName] >= 2 {
		s.mu.Unlock()
		httpapi.WriteError(w, httpapi.TooManyRequests("An active stream already exists", 1))
		return
	}
	s.active[b.NodeName]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.active[b.NodeName]--; s.active[b.NodeName] == 0 {
			delete(s.active, b.NodeName)
		}
		s.mu.Unlock()
	}()

	// Never outlive the authenticating leaf. Periodic reconnects also pick up
	// rotations, a fresh API binding and a new fully synchronized snapshot.
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Minute)
	defer cancel()
	ctx, end := context.WithDeadline(ctx, r.TLS.VerifiedChains[0][0].NotAfter)
	defer end()
	changed := s.source.changes()
	last, err := s.source.snapshot(ctx, b, true)
	if err != nil {
		if errors.Is(err, errDenied) {
			httpapi.WriteError(w, httpapi.AccessDenied("read this worker's policy", false))
			return
		}
		e := httpapi.Unavailable("Policy is synchronizing", nil)
		e.RetryAfter = 1
		httpapi.WriteError(w, e)
		return
	}
	controller := http.NewResponseController(w)
	var seq uint64
	send := func(snapshot *policy.Snapshot, closed bool) bool {
		if ctx.Err() != nil {
			return false
		}
		seq++
		data, more := encodeFrame(frame{Version: 1, Sequence: seq, Binding: b, Policy: snapshot, Closed: closed}, maxFrame)
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		defer controller.SetWriteDeadline(time.Time{})
		if _, err := w.Write(data); err != nil {
			return false
		}
		return controller.Flush() == nil && more
	}
	w.Header().Set("Content-Type", streamType)
	if !send(&last, false) {
		return
	}
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !send(nil, false) {
				return
			}
		case <-changed:
			changed = s.source.changes()
			next, err := s.source.snapshot(ctx, b, false)
			if err != nil {
				if errors.Is(err, errDenied) {
					send(nil, true)
				}
				return
			}
			if !reflect.DeepEqual(last, next) {
				if !send(&next, false) {
					return
				}
				last = next
			}
		}
	}
}
