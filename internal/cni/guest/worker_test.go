package guest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containernetworking/cni/libcni"
	"github.com/containernetworking/cni/pkg/skel"

	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/plugin"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

type feed struct {
	ctx    context.Context
	events chan policy.Snapshot
}

func (f *feed) close() {}
func (f *feed) next() (policy.Snapshot, error) {
	select {
	case <-f.ctx.Done():
		return policy.Snapshot{}, f.ctx.Err()
	case snap, ok := <-f.events:
		if !ok {
			return policy.Snapshot{}, io.EOF
		}
		return snap, nil
	}
}

type fixture struct {
	mu                            sync.Mutex
	calls                         []string
	feeds                         chan *feed
	badProxy, badApply, badRemove bool
}

func (f *fixture) record(op string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, op)
}
func (f *fixture) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, " ")
}

func makeWorker(t *testing.T, path string) (*worker, *fixture, ipamd.GuestRequest) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	b := testBinding()
	f := &fixture{feeds: make(chan *feed, 4)}
	d := &worker{ctx: ctx, config: Config{Binding: b, MTU: 1500}, path: path, log: slog.New(slog.DiscardHandler)}
	d.net = datapath{
		wire: func(_ string, _ string, _ string, a ipamd.AddResponse) (net.HardwareAddr, error) {
			if a.IPv4 != b.PodIPv4 || a.IPv6 != b.PodIPv6 || a.MTU != 1500 {
				return nil, errors.New("unexpected lease")
			}
			f.record("wire")
			return net.ParseMAC("02:00:00:00:00:01")
		},
		unwire: func(_ string, _ string, _ []netip.Addr) error {
			f.record("unwire")
			if f.badRemove {
				return errors.New("remove failed")
			}
			return nil
		},
		check:     func(_ string, _ string, _ []netip.Addr) error { return nil },
		installed: func(context.Context, string) bool { return true },
		proxy: func(context.Context) error {
			f.record("proxy")
			if f.badProxy {
				return errors.New("not synchronized")
			}
			return nil
		},
		apply: func(_ context.Context, rs string) error {
			switch {
			case rs == closedGate(d.config):
				f.record("close")
			case f.badApply:
				f.record("failed")
				return errors.New("nft failed")
			case strings.Contains(rs, "jump in_"):
				f.record("deny")
			default:
				f.record("open")
			}
			return nil
		},
	}
	d.connect = func(ctx context.Context) (subscription, error) {
		select {
		case feed := <-f.feeds:
			feed.ctx = ctx
			f.record("connect")
			return feed, nil
		default:
			return nil, errSync
		}
	}
	t.Cleanup(func() { cancel(); d.wg.Wait() })
	req := ipamd.GuestRequest{AddRequest: ipamd.AddRequest{ContainerID: "first", IfName: "eth0", Netns: "/run/netns/test", Namespace: b.Namespace, Pod: b.PodName}, PodUID: b.PodUID}
	return d, f, req
}

func queue(f *fixture) *feed {
	next := &feed{events: make(chan policy.Snapshot, 4)}
	next.events <- policy.Resolve(policy.State{}, policy.Pod{})
	f.feeds <- next
	return next
}

func TestGuestConflist(t *testing.T) {
	l, err := libcni.NetworkConfFromBytes([]byte(conflist))
	if err != nil || len(l.Plugins) != 1 || l.Plugins[0].Network.Type != "ezgh-vpc-cni" || !strings.Contains(string(l.Plugins[0].Bytes), `"guest":true`) {
		t.Fatalf("expected routed guest config only: %v %v", l, err)
	}
}

func TestSingleLease(t *testing.T) {
	d, f, req := makeWorker(t, filepath.Join(t.TempDir(), "owner"))
	ctx := t.Context()
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ipamd.GuestRequest){
		func(r *ipamd.GuestRequest) { r.PodUID = "" },
		func(r *ipamd.GuestRequest) { r.PodUID = "wrong" },
		func(r *ipamd.GuestRequest) { r.Namespace = "other" },
		func(r *ipamd.GuestRequest) { r.Pod = "other" },
		func(r *ipamd.GuestRequest) { r.IfName = "eth1" },
		func(r *ipamd.GuestRequest) { r.Netns = "" },
	} {
		bad := req
		mutate(&bad)
		if _, err := d.do(ctx, "add", bad); err == nil {
			t.Fatal("admitted bad lease")
		}
	}
	if f.log() != "close" {
		t.Fatal(f.log())
	}
	active := queue(f)
	out, err := d.do(ctx, "add", req)
	if err != nil || out.IPv4 != d.config.PodIPv4 || out.IPv6 != d.config.PodIPv6 || out.PodMAC == "" {
		t.Fatalf("add %+v: %v", out, err)
	}
	if _, err := d.do(ctx, "check", req); err != nil {
		t.Fatal(err)
	}
	if again, err := d.do(ctx, "add", req); err != nil || again != out {
		t.Fatalf("repeated add %+v %v", again, err)
	}
	other := req
	other.ContainerID = "second"
	if _, err := d.do(ctx, "add", other); err == nil {
		t.Fatal("concurrent ownership")
	}
	if _, err := d.do(ctx, "del", other); err != nil {
		t.Fatal(err)
	}
	if strings.Count(f.log(), "wire") != 1 || !strings.HasSuffix(f.log(), "open") {
		t.Fatal(f.log())
	}
	active.events <- policy.Snapshot{}
	awaitLog(t, f, "deny")
	close(active.events)
	next := queue(f)
	awaitLog(t, f, "deny connect open")
	if _, err := d.do(ctx, "del", req); err != nil {
		t.Fatal(err)
	}
	if _, err := d.do(ctx, "del", req); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(f.log(), "close unwire") {
		t.Fatal(f.log())
	}
	next.events <- policy.Snapshot{}
	queue(f)
	if _, err := d.do(ctx, "add", other); err != nil {
		t.Fatal(err)
	}
	if _, err := d.do(ctx, "del", req); err != nil {
		t.Fatal(err)
	}
	if _, err := d.do(ctx, "check", other); err != nil {
		t.Fatal(err)
	}
	if strings.Count(f.log(), "deny") != 1 || strings.Count(f.log(), "unwire") != 1 {
		t.Fatal(f.log())
	}
}

func awaitLog(t *testing.T, f *fixture, suffix string) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		if strings.HasSuffix(f.log(), suffix) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected suffix %s, got %s", suffix, f.log())
}

func TestFailedAddAndRecovery(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "owner")
	d, f, req := makeWorker(t, path)
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	f.badProxy = true
	if _, err := d.do(ctx, "add", req); err == nil {
		t.Fatal("admitted without proxy")
	}
	f.badProxy = false
	if _, err := d.do(ctx, "add", req); err == nil {
		t.Fatal("admitted without a policy stream")
	}
	queue(f)
	f.badApply = true
	if _, err := d.do(ctx, "add", req); err == nil || strings.Contains(f.log(), "open") {
		t.Fatalf("admitted after nft failure: %s", f.log())
	}
	f.badApply = false
	queue(f)
	if _, err := d.do(ctx, "add", req); err != nil {
		t.Fatal(err)
	}
	d.cancel()
	d.wg.Wait()
	restarted, g, _ := makeWorker(t, path)
	if err := restarted.restore(); err != nil {
		t.Fatal(err)
	}
	other := req
	other.ContainerID = "replacement"
	if _, err := restarted.do(ctx, "add", other); err == nil {
		t.Fatal("lost lease owner after restart")
	}
	if _, err := restarted.do(ctx, "check", req); err != nil {
		t.Fatal(err)
	}
	g.badRemove = true
	if _, err := restarted.do(ctx, "del", req); err == nil {
		t.Fatal("ignored failed cleanup")
	}
	if _, err := restarted.do(ctx, "add", other); err == nil {
		t.Fatal("reused lease before DEL completed")
	}
	final, h, _ := makeWorker(t, path)
	if err := final.restore(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(h.log(), "close unwire") {
		t.Fatal(h.log())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("retirement was not finished")
	}
}

func TestGuestPluginSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ezgh-guest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	d, f, req := makeWorker(t, filepath.Join(dir, "owner"))
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "guest.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/guest/{operation}", d.handle)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, mux) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	client := ipamd.Client{Socket: path}
	if _, err := client.Add(ctx, req.AddRequest); err == nil {
		t.Fatal("served regular IPAM on guest socket")
	}
	args := &skel.CmdArgs{ContainerID: req.ContainerID, IfName: req.IfName, Netns: req.Netns, Args: "K8S_POD_NAMESPACE=" + req.Namespace + ";K8S_POD_NAME=" + req.Pod + ";IgnoreUnknown=1"}
	config := &plugin.NetConf{Socket: path, Guest: true}
	if _, err := plugin.Add(config, args); err == nil {
		t.Fatal("accepted missing UID")
	}
	args.Args += ";K8S_POD_UID=" + req.PodUID
	queue(f)
	out, err := plugin.Add(config, args)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.IPs) != 2 || out.IPs[0].Address.String() != d.config.PodIPv4.String()+"/32" ||
		out.IPs[1].Address.String() != d.config.PodIPv6.String()+"/128" || out.Interfaces[1].Sandbox != req.Netns {
		t.Fatalf("wrong guest result: %+v", out)
	}
	if _, err := client.Guest(ctx, "check", req); err != nil {
		t.Fatal(err)
	}
	del := ipamd.GuestRequest{AddRequest: ipamd.AddRequest{ContainerID: req.ContainerID, IfName: req.IfName}}
	if _, err := client.Guest(ctx, "del", del); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(f.log(), "close unwire") {
		t.Fatal(f.log())
	}
}

func TestFailedUpdateClosesUntilRepaired(t *testing.T) {
	d, f, req := makeWorker(t, filepath.Join(t.TempDir(), "owner"))
	ctx := t.Context()
	active := queue(f)
	if _, err := d.do(ctx, "add", req); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	f.badApply = true
	d.mu.Unlock()
	active.events <- policy.Snapshot{}
	awaitLog(t, f, "failed close")
	if _, err := d.do(ctx, "check", req); err == nil {
		t.Fatal("attachment ready with failed policy")
	}
	d.mu.Lock()
	f.badApply = false
	d.mu.Unlock()
	queue(f)
	awaitLog(t, f, "connect proxy open")
	if _, err := d.do(ctx, "check", req); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.net.installed = func(context.Context, string) bool { return false }
	d.mu.Unlock()
	if _, err := d.do(ctx, "check", req); err == nil {
		t.Fatal("attachment ready after losing the policy table")
	}
	if !strings.HasSuffix(f.log(), "close") {
		t.Fatal(f.log())
	}
}
