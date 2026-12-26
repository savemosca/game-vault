// Command gamevault runs the Game Vault server: a ConnectRPC API over a SQLite catalog of your
// games and every copy you own of them (keys, store libraries, physical discs).
//
// The wiring itself is internal/app, shared with the API's end-to-end tests; this file loads the
// configuration, opens the database and the log, picks the real plugins, starts the background
// jobs and serves.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"gamevault/internal/adapters/outbound/logfile"
	"gamevault/internal/adapters/outbound/sqlite"
	"gamevault/internal/adapters/outbound/tlspolicy"
	"gamevault/internal/app"
	"gamevault/internal/config"
	"gamevault/internal/domain/settings"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		return err
	}

	if err := os.MkdirAll(cfg.ConfigDir, 0o755); err != nil {
		return err
	}

	// Logging: terminal + rotated files in config/logs. The level is a LevelVar so it can be
	// changed live from the UI; saved settings are applied once the database is open.
	level := new(slog.LevelVar)

	logFiles, err := logfile.Open(cfg.LogDir(), level, settings.DefaultLogging())
	if err != nil {
		return err
	}
	// Closing flushes the log; if that fails there is nowhere left to report it.
	defer func() { _ = logFiles.Close() }()

	log := slog.New(slog.NewTextHandler(io.MultiWriter(os.Stderr, logFiles), &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := sqlite.Open(ctx, cfg.DatabasePath(), cfg.BackupDir())
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Error("closing the database", "error", err)
		}
	}()

	plugins, err := newPlugins(log)
	if err != nil {
		return err
	}

	// Certificate validation applies to every outgoing HTTPS request (they all use the default
	// transport). It must be installed, and the saved setting applied by Build, before any
	// background job starts: Install writes to the shared transport, which would race with a job
	// already using it, and until the setting is applied requests would ignore it.
	transport := http.DefaultTransport.(*http.Transport)
	certs := tlspolicy.Install(transport)
	http.DefaultTransport = certs.PublicOnlyTransport(transport)

	// Waited for before the databases close, so a store session renewed meanwhile is saved.
	var jobs sync.WaitGroup

	vault, err := app.Build(ctx, cfg, db, logFiles, log,
		app.WithPlugins(plugins), app.WithCertificatePolicy(certs), app.WithVersion(version),
		// A copy of the config holds the connections' real secrets: a test server never sends.
		app.WithSending(!cfg.NoUnattended),
		app.WithUserVaults(
			func(log *slog.Logger) (app.Plugins, error) { return newPlugins(log) },
			func(vault *app.App) { startJobs(tlspolicy.PublicOnly(ctx), cfg, vault, &jobs) },
		))
	if err != nil {
		return err
	}

	defer func() {
		if err := vault.Close(); err != nil {
			log.Error("closing the users' databases", "error", err)
		}
	}()

	if cfg.NoUnattended {
		log.Warn("scheduled scans, keep-alives, price estimates, the background details scan and the home page's deals and releases and notifications are off (-no-unattended)")
	}

	startJobs(ctx, cfg, vault, &jobs)

	if err := vault.OpenUserVaults(ctx); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s (is another Game Vault already running? use -addr to pick another port): %w", cfg.Addr, err)
	}

	srv := &http.Server{
		Handler:           vault.Handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		<-ctx.Done()

		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := srv.Shutdown(shutdown); err != nil {
			log.Warn("requests still running at shutdown were cut off", "error", err)
		}
	}()

	log.Info("game vault started", "version", version, "addr", "http://"+cfg.Addr, "config_dir", cfg.ConfigDir, "ui", cfg.UIDir != "")

	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	// Serve returns when the shutdown begins: the requests still running, then the jobs, get their time.
	<-stopped

	idle := make(chan struct{})

	go func() {
		jobs.Wait()
		close(idle)
	}()

	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		log.Warn("background jobs still running at shutdown were cut off")
	}

	log.Info("game vault stopped")

	return nil
}

// startJobs starts the background jobs of a vault (only after Build applied the TLS policy and the
// security settings). Every job that makes requests nobody asked for at that moment is off with
// -no-unattended. The auto-linker stays on: without the details scanner it only searches games a
// person opened.
func startJobs(ctx context.Context, cfg config.Config, vault *app.App, jobs *sync.WaitGroup) {
	if !cfg.NoUnattended {
		jobs.Go(func() { vault.Sync.RunScheduler(ctx, time.Minute, 30*time.Minute) })
		jobs.Go(func() { vault.Sync.RunKeepAlive(ctx, time.Minute, 10*time.Minute) })
		jobs.Go(func() { vault.Valuation.RunScheduler(ctx) })
		jobs.Go(func() { vault.Media.Details.RunScanner(ctx, 2*time.Second) }) // 2-4 s apart: gentle enough for the strictest store API (Steam: ~200 requests / 5 min)
		jobs.Go(func() { vault.Home.Run(ctx) })                                // deals every 6 h, releases every 24 h, ±10 %
		jobs.Go(func() { vault.Notify.Run(ctx) })                              // delivers the queued notifications
		jobs.Go(func() { vault.NotifyWatcher.Run(ctx) })                       // Health's problems, checked every minute
		jobs.Go(func() { vault.NotifyDaily.Run(ctx) })                         // expiring keys and releases out, once a day
	}

	jobs.Go(func() { vault.Media.AutoLinks.Run(ctx, 2*time.Second) }) // one game at a time, jittered, after cover downloads
	jobs.Go(func() { vault.Media.Photos.RunCleanup(ctx, time.Hour, 24*time.Hour) })

	if cfg.BackupInterval > 0 {
		jobs.Go(func() { vault.System.RunScheduledBackups(ctx, cfg.BackupInterval) })
	}
}
