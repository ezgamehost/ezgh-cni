package guest

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/plugin"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
)

// attachment is the only local reservation. It survives daemon restarts in
// tmpfs, never a reboot. An empty PodMAC means ADD was interrupted. Retiring
// means an explicit DEL must finish even if its original client went away.
type attachment struct {
	Binding  Binding            `json:"binding"`
	Request  ipamd.GuestRequest `json:"request"`
	PodMAC   string             `json:"podMac"`
	Retiring bool               `json:"retiring"`
}

type subscription interface {
	next() (policy.Snapshot, error)
	close()
}

type datapath struct {
	wire      func(string, string, string, ipamd.AddResponse) (net.HardwareAddr, error)
	unwire    func(string, string, []netip.Addr) error
	check     func(string, string, []netip.Addr) error
	proxy     func(context.Context) error
	installed func(context.Context, string) bool
	apply     func(context.Context, string) error
}

// The guest daemon, rather than separate plugin processes, owns both sides of
// each network mutation. Serialize ADD/CHECK/DEL with all policy transactions.
type worker struct {
	ctx     context.Context
	config  Config
	path    string
	log     *slog.Logger
	net     datapath
	connect func(context.Context) (subscription, error)
	wg      sync.WaitGroup
	mu      sync.Mutex
	owner   *attachment
	ready   bool
	cancel  context.CancelFunc
}

func (d *worker) addresses() []netip.Addr { return []netip.Addr{d.config.PodIPv4, d.config.PodIPv6} }

func (d *worker) matches(r ipamd.GuestRequest) bool {
	return r.PodUID == d.config.PodUID && r.Namespace == d.config.Namespace && r.Pod == d.config.PodName &&
		r.IfName == "eth0" && r.ContainerID != "" && filepath.IsAbs(r.Netns)
}

func (d *worker) save() error {
	b, err := json.Marshal(d.owner)
	if err != nil {
		return err
	}
	return ipamd.WriteFile(d.path, b, 0600)
}

func (d *worker) present() bool {
	ctx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	r := d.owner.Request
	return d.net.check(r.ContainerID, r.IfName, d.addresses()) == nil && d.net.installed(ctx, plugin.VethName(r.ContainerID, r.IfName))
}

func (d *worker) restore() error {
	raw, err := os.ReadFile(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return d.net.apply(d.ctx, closedGate(d.config))
	}
	var a attachment
	if err != nil || decode(raw, &a) != nil || a.Binding != d.config.Binding || !d.matches(a.Request) {
		return errors.Join(errors.New("invalid saved guest attachment"), d.net.apply(d.ctx, closedGate(d.config)))
	}
	d.owner = &a
	if a.Retiring {
		return d.retire()
	}
	// A running veth keeps its last good kernel policy through an interruption.
	// Never infer a new owner or open a missing table from the checkpoint.
	if a.PodMAC == "" {
		return d.net.apply(d.ctx, closedGate(d.config))
	}
	if _, err := net.ParseMAC(a.PodMAC); err != nil {
		return errors.Join(errors.New("invalid saved guest MAC"), d.net.apply(d.ctx, closedGate(d.config)))
	}
	d.ready = d.present()
	if !d.ready {
		if err := d.net.apply(d.ctx, closedGate(d.config)); err != nil {
			return err
		}
	}
	d.reconnect(&a)
	return nil
}

func (d *worker) reconnect(a *attachment) {
	ctx, cancel := context.WithCancel(d.ctx)
	d.cancel = cancel
	d.wg.Go(func() { d.follow(ctx, a, nil) })
}

func (d *worker) do(ctx context.Context, op string, r ipamd.GuestRequest) (ipamd.GuestResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out ipamd.GuestResponse
	if ctx.Err() != nil || d.ctx.Err() != nil {
		return out, context.Canceled
	}
	if r.ContainerID == "" || r.IfName != "eth0" {
		return out, errDenied
	}
	if op == "del" {
		// CNI DEL can omit the namespace path and all K8S arguments. Only
		// the exact owning sandbox ID may take down the shared /32 and /128.
		if d.owner == nil || r.ContainerID != d.owner.Request.ContainerID {
			return out, nil
		}
		if (r.Netns != "" && r.Netns != d.owner.Request.Netns) || (r.PodUID != "" && r.PodUID != d.config.PodUID) ||
			(r.Namespace != "" && r.Namespace != d.config.Namespace) || (r.Pod != "" && r.Pod != d.config.PodName) {
			return out, errDenied
		}
		return out, d.retire()
	}
	if (op != "add" && op != "check") || !d.matches(r) {
		return out, errDenied
	}
	out.AddResponse = ipamd.AddResponse{IPv4: d.config.PodIPv4, IPv6: d.config.PodIPv6, MTU: d.config.MTU}
	if d.owner != nil {
		if d.owner.Request != r || d.owner.Retiring {
			return out, errDenied
		}
		if d.ready {
			if d.present() {
				out.PodMAC = d.owner.PodMAC
				return out, nil
			}
			// A missing policy table or damaged route invalidates readiness.
			// Close now and require a fresh snapshot, even on a quiet stream.
			d.cancel()
			err := d.closeGate()
			d.reconnect(d.owner)
			return out, errors.Join(errSync, err)
		}
		if d.owner.PodMAC != "" || op == "check" {
			return out, errSync
		}
		// The same ADD may retry its own incomplete wiring after a crash.
		if err := d.retire(); err != nil {
			return out, err
		}
	}
	if op == "check" {
		return out, errDenied
	}
	if err := d.add(ctx, r, out.AddResponse); err != nil {
		return out, err
	}
	out.PodMAC = d.owner.PodMAC
	return out, nil
}

func (d *worker) add(req context.Context, r ipamd.GuestRequest, lease ipamd.AddResponse) (err error) {
	if err = d.net.apply(req, closedGate(d.config)); err != nil {
		return err
	}
	a := &attachment{Binding: d.config.Binding, Request: r}
	d.owner = a
	if err = d.save(); err != nil {
		d.owner = nil
		return err
	}
	ctx, cancel := context.WithCancel(d.ctx)
	stop := context.AfterFunc(req, cancel)
	var sub subscription
	defer func() {
		stop()
		if err != nil {
			cancel()
			if sub != nil {
				sub.close()
			}
			err = errors.Join(err, d.retire())
		}
	}()
	mac, err := d.net.wire(r.Netns, r.ContainerID, r.IfName, lease)
	if err != nil {
		return err
	}
	if err = d.net.proxy(ctx); err != nil {
		return err
	}
	sub, err = d.connect(ctx)
	if err != nil {
		return err
	}
	snap, err := sub.next()
	if err != nil {
		return err
	}
	if !stop() || req.Err() != nil {
		return context.Canceled
	}
	if err = d.install(ctx, a, snap); err != nil {
		return err
	}
	a.PodMAC = mac.String()
	if err = d.save(); err != nil {
		return err
	}
	d.cancel = cancel
	d.wg.Go(func() { d.follow(ctx, a, sub) })
	return nil
}

func (d *worker) install(ctx context.Context, a *attachment, snap policy.Snapshot) error {
	r := a.Request
	if !d.ready {
		if err := d.net.check(r.ContainerID, r.IfName, d.addresses()); err != nil {
			return err
		}
		if err := d.net.proxy(ctx); err != nil {
			return err
		}
	}
	rs, err := rules(d.config, plugin.VethName(r.ContainerID, r.IfName), snap)
	if err != nil {
		return err
	}
	if err := d.net.apply(ctx, rs); err != nil {
		return err
	}
	d.ready = true
	return nil
}

// A failed policy replacement must not leave an older allow in effect.
// If the kernel cannot even install the closed gate, disconnect the veth and
// retain ownership until explicit cleanup.
func (d *worker) closeGate() error {
	d.ready = false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.net.apply(ctx, closedGate(d.config)); err != nil {
		r := d.owner.Request
		return errors.Join(err, d.net.unwire(r.ContainerID, r.IfName, d.addresses()))
	}
	return nil
}

func (d *worker) retire() error {
	if d.cancel != nil {
		d.cancel()
		d.cancel = nil
	}
	d.owner.Retiring = true
	// Persist intent before changing the device, and keep it on every failure.
	if err := d.save(); err != nil {
		return errors.Join(err, d.closeGate())
	}
	if err := d.closeGate(); err != nil {
		return err
	}
	r := d.owner.Request
	if err := d.net.unwire(r.ContainerID, r.IfName, d.addresses()); err != nil {
		return err
	}
	if err := os.Remove(d.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	d.owner = nil
	return nil
}

// follow keeps the kernel rules through transport loss. On a gap the stream
// ends, and a new connection begins with a fresh authoritative snapshot.
// A delayed message cannot affect a replacement attachment, even for the same Pod.
func (d *worker) follow(ctx context.Context, a *attachment, sub subscription) {
	defer func() {
		if sub != nil {
			sub.close()
		}
	}()
	backoff := time.Second
	for ctx.Err() == nil {
		var err error
		if sub == nil {
			sub, err = d.connect(ctx)
		}
		var snap policy.Snapshot
		if err == nil {
			snap, err = sub.next()
		}
		d.mu.Lock()
		if d.owner != a || a.Retiring || ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		if err == nil {
			err = d.install(ctx, a, snap)
			if err != nil {
				err = errors.Join(err, d.closeGate())
			}
		} else if errors.Is(err, errDenied) && d.ready {
			err = errors.Join(err, d.closeGate())
		}
		d.mu.Unlock()
		if err == nil {
			backoff = time.Second
			continue
		}
		if sub != nil {
			sub.close()
			sub = nil
		}
		d.log.Warn("guest policy unavailable, reconnecting", "retrySeconds", backoff.Seconds())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 15*time.Second)
	}
}
