package guest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

const (
	// PolicyPort is the private control-plane listener, separate from the loopback autoscaler provider.
	PolicyPort = "9457"
	streamPath = "/internal/v1/sandbox-policy"
	streamType = "application/x-ndjson"
	maxFrame   = 8 << 20
	heartbeat  = 15 * time.Second
)

// Each new TLS stream starts at sequence 1 with a full snapshot. All changes
// are full replacements. A nil policy after the first frame is a keepalive.
type frame struct {
	Version  int              `json:"version"`
	Sequence uint64           `json:"sequence"`
	Binding  Binding          `json:"binding"`
	Policy   *policy.Snapshot `json:"policy"`
	Closed   bool             `json:"closed,omitempty"`
}

// Only a complete newline-delimited transaction can replace a policy. Scanner's
// default ScanLines would also accept a final record cut off before its newline.
func frameScanner(r io.Reader, limit int) *bufio.Scanner {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, min(16<<10, limit)), limit)
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil
	})
	return scan
}

func roots(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid cluster CA")
	}
	return pool, nil
}

func clientTransport(c Config) (*http.Transport, error) {
	pool, err := roots(c.CAFile)
	if err != nil {
		return nil, err
	}
	// Never use HTTP_PROXY, follow a redirect, or reuse an old client identity.
	return &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
				return &cert, err
			}},
		DisableKeepAlives: true, DisableCompression: true,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 12 * time.Second,
	}, nil
}

type stream struct {
	binding Binding
	scanner *bufio.Scanner
	body    io.ReadCloser
	cancel  context.CancelFunc
	seq     uint64
}

func subscribe(parent context.Context, endpoint string, b Binding, transport http.RoundTripper) (*stream, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("invalid policy endpoint")
	}
	ctx, cancel := context.WithCancel(parent)
	raw, _ := json.Marshal(b)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(u.Hostname(), PolicyPort)+streamPath, bytes.NewReader(raw))
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", streamType)
	// RoundTrip, not Client.Do: the only permitted destination is this member.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != streamType {
		cancel()
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			return nil, errDenied
		}
		return nil, errSync
	}
	scan := frameScanner(resp.Body, maxFrame)
	return &stream{binding: b, scanner: scan, body: resp.Body, cancel: cancel}, nil
}

func (s *stream) close() { s.cancel(); _ = s.body.Close() }

func (s *stream) next() (policy.Snapshot, error) {
	for {
		wait := 3 * heartbeat
		if s.seq == 0 {
			wait = 10 * time.Second
		}
		timer := time.AfterFunc(wait, s.cancel)
		ok := s.scanner.Scan()
		if !timer.Stop() || !ok {
			return policy.Snapshot{}, errSync
		}
		var msg frame
		if decode(s.scanner.Bytes(), &msg) != nil || msg.Version != 1 || msg.Binding != s.binding || msg.Sequence != s.seq+1 {
			return policy.Snapshot{}, errSync
		}
		if msg.Closed {
			return policy.Snapshot{}, errDenied
		}
		if s.seq == 0 && msg.Policy == nil {
			return policy.Snapshot{}, errSync
		}
		s.seq = msg.Sequence
		if msg.Policy != nil {
			return *msg.Policy, nil
		}
	}
}
