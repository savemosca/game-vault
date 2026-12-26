package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	gosync "sync"

	"github.com/google/uuid"

	"gamevault/internal/adapters/inbound/rpc"
	"gamevault/internal/adapters/outbound/sqlite"
	"gamevault/internal/adapters/outbound/tlspolicy"
	"gamevault/internal/application/auth"
	"gamevault/internal/config"
	domainauth "gamevault/internal/domain/auth"
)

// vaults keeps the vaults of the users other than the owner. Each is Game Vault built again on a
// database and folders of its own, so no query can reach another user's games, keys or store sessions.
type vaults struct {
	cfg  config.Config
	log  *slog.Logger
	opts options
	auth *auth.Service

	mu     gosync.Mutex
	open   map[string]openVault
	closed bool
}

type openVault struct {
	db      *sqlite.DB
	handler http.Handler
}

func newVaults(cfg config.Config, log *slog.Logger, o options, a *auth.Service) *vaults {
	return &vaults{
		cfg:  cfg,
		log:  log,
		opts: o,
		auth: a,
		open: map[string]openVault{},
	}
}

// handler returns the handler of a vault, opening it the first time.
func (v *vaults) handler(ctx context.Context, vault string) (http.Handler, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.closed {
		return nil, errors.New("the server is stopping")
	}

	if o, ok := v.open[vault]; ok {
		return o.handler, nil
	}

	// The vault names a folder. It comes from the database, but it must never lead out of users/.
	if err := uuid.Validate(vault); err != nil {
		return nil, fmt.Errorf("vault %q: %w", vault, err)
	}

	// A browser that gives up must not leave a migration half-way.
	o, err := v.build(context.WithoutCancel(ctx), vault)
	if err != nil {
		return nil, err
	}

	v.open[vault] = o

	return o.handler, nil
}

func (v *vaults) build(ctx context.Context, vault string) (openVault, error) {
	cfg, log := v.cfg.ForVault(vault), v.log.With("vault", vault)

	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		return openVault{}, err
	}

	o := v.opts

	plugins, err := o.newPlugins(log)
	if err != nil {
		return openVault{}, err
	}

	o.plugins = plugins

	db, err := sqlite.Open(ctx, cfg.DatabasePath(), cfg.BackupDir())
	if err != nil {
		return openVault{}, err
	}

	app, handlers, err := buildVault(cfg, db, log, o)
	if err != nil {
		_ = db.Close() // the first error is the one worth reporting
		return openVault{}, err
	}

	vaultHandler := rpc.NewVaultHandler(handlers, log)
	app.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vaultHandler.ServeHTTP(w, r.WithContext(tlspolicy.PublicOnly(r.Context())))
	})

	if o.startJobs != nil {
		o.startJobs(app)
	}

	return openVault{
		db:      db,
		handler: app.Handler,
	}, nil
}

// OpenUserVaults opens the vault of every user, so their scheduled scans and backups run before they
// come back. One that cannot be opened is logged and keeps nobody else out.
func (a *App) OpenUserVaults(ctx context.Context) error {
	if a.vaults == nil {
		return nil
	}

	users, err := a.vaults.auth.Users(ctx)
	if err != nil {
		return err
	}

	for _, u := range users {
		if u.Vault == domainauth.MainVault {
			continue
		}

		if _, err := a.vaults.handler(ctx, u.Vault); err != nil {
			a.vaults.log.Error("opening a user's vault", "username", u.Username, "vault", u.Vault, "error", err)
		}
	}

	return nil
}

// Close closes the databases of the users' vaults. The main one belongs to who called Build.
func (a *App) Close() error {
	if a.vaults == nil {
		return nil
	}

	a.vaults.mu.Lock()
	defer a.vaults.mu.Unlock()

	a.vaults.closed = true

	var errs []error
	for _, o := range a.vaults.open {
		errs = append(errs, o.db.Close())
	}

	return errors.Join(errs...)
}
