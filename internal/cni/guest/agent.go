package guest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ezgamehost/ezgh-cni/internal/cni/ipamd"
	"github.com/ezgamehost/ezgh-cni/internal/cni/nft"
	"github.com/ezgamehost/ezgh-cni/internal/cni/plugin"
	"github.com/ezgamehost/ezgh-cni/internal/cni/policy"
	"github.com/ezgamehost/ezgh-cni/internal/kit/httpapi"
)

const conflist = `{"cniVersion":"1.0.0","name":"ezgh-vpc-cni","plugins":[{"type":"ezgh-vpc-cni","guest":true,"socket":"/run/ezgh-vpc-cni/guest.sock"}]}
`

func installed(ctx context.Context, veth string) bool {
	for _, chain := range []string{"from_pod", "to_pod"} {
		data, err := exec.CommandContext(ctx, "nft", "list", "chain", "inet", nft.Table, chain).Output()
		if err != nil || !bytes.Contains(data, []byte(veth)) {
			return false
		}
	}
	return exec.CommandContext(ctx, "nft", "list", "chain", "inet", policy.Table, "forward").Run() == nil
}

// Run starts the local service before kubelet. Publishing the dedicated
// conflist makes the runtime network-ready without waiting for Pod binding.
// ADD itself always waits for the exact bound Pod's first policy.
func Run(parent context.Context, configPath string, log *slog.Logger) error {
	info, err := os.Stat(configPath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16<<10 {
		return errors.New("guest configuration must be a private regular file")
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return err
	}
	tr, err := clientTransport(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(ipamd.Dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(ipamd.Dir, "guest.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("lock guest socket: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	d := &worker{
		ctx: ctx, config: cfg, path: filepath.Join(ipamd.Dir, "attachment.json"), log: log,
		net: datapath{wire: plugin.Wire, unwire: plugin.Unwire, check: plugin.Check,
			proxy: func(ctx context.Context) error { return checkProxy(ctx, healthURL) }, installed: installed,
			apply: func(ctx context.Context, rs string) error {
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				return nft.Apply(ctx, rs)
			}},
		connect: func(ctx context.Context) (subscription, error) {
			s, err := subscribe(ctx, cfg.Endpoint, cfg.Binding, tr)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
	}
	defer func() { cancel(); d.wg.Wait() }()
	if err := d.restore(); err != nil {
		return err
	}
	if cfg.PodIdentity {
		if err := (ipamd.Kernel{}).EnsurePIA(); err != nil {
			return fmt.Errorf("guest identity address: %w", err)
		}
	}
	if err := os.Remove(ipamd.GuestSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.Listen("unix", ipamd.GuestSocket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(ipamd.GuestSocket, 0600); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/guest/{operation}", d.handle)
	if err := os.MkdirAll(filepath.Dir(ipamd.Conflist), 0755); err != nil {
		return err
	}
	if err := ipamd.WriteFile(ipamd.Conflist, []byte(conflist), 0644); err != nil {
		return err
	}
	log.Info("guest CNI ready")
	return serve(ctx, ln, httpapi.AccessLog(log, mux))
}

func (d *worker) handle(w http.ResponseWriter, r *http.Request) {
	var in ipamd.GuestRequest
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil || decode(raw, &in) != nil {
		httpapi.WriteError(w, httpapi.InvalidRequest("Invalid guest attachment request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := d.do(ctx, r.PathValue("operation"), in)
	if errors.Is(err, errDenied) {
		httpapi.WriteError(w, httpapi.AccessDenied("modify this guest attachment", false))
		return
	}
	if err != nil {
		e := httpapi.Unavailable("Guest networking is not ready", nil)
		e.RetryAfter = 1
		httpapi.WriteError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, out)
}
