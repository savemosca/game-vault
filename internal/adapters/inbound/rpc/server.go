// Package rpc is the driving adapter: it exposes the application use cases over ConnectRPC
// (Connect, gRPC and gRPC-Web protocols) and optionally serves the built web UI.
package rpc

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"connectrpc.com/connect"
	connectcors "connectrpc.com/cors"
	"github.com/rs/cors"

	appauth "gamevault/internal/application/auth"
	"gamevault/internal/application/media"
	"gamevault/internal/config"
	"gamevault/internal/domain/auth"
	"gamevault/internal/gen/gamevault/v1/gamevaultv1connect"
)

// Handlers groups the service implementations to mount.
type Handlers struct {
	VaultHandlers

	Logs *LogHandler
	Auth *AuthHandler

	// AuthService identifies callers for every request (see authMiddleware).
	AuthService *appauth.Service
}

// VaultHandlers are the services of one vault: a user's catalog, sources and settings.
type VaultHandlers struct {
	Games   *GameHandler
	Sources *SourceHandler
	System  *SystemHandler

	// MediaRPC serves the provider, cover, lookup and metadata services.
	MediaRPC *MediaHandler

	// Covers, Assets, Photos and Proxy serve the images over plain HTTP.
	Covers *media.Covers
	Assets *media.Assets
	Photos *media.Photos
	Proxy  *media.ImageProxy

	// Fields serves the custom field definitions.
	Fields *FieldHandler

	// Valuation serves the second-hand price estimates.
	Valuation *ValuationHandler

	// Health serves what needs the user's attention.
	Health *HealthHandler

	// Ownership serves the "do I own it?" lookup.
	Ownership *OwnershipHandler

	// Home serves the home page's external blocks.
	Home *HomeHandler

	// Catalog serves the catalog of game systems.
	Catalog *CatalogHandler

	// Notifications serves the notification connections.
	Notifications *NotificationHandler
}

// Options configures the HTTP handler.
type Options struct {
	// UIDir is a directory with the built web app (web/dist). Empty disables serving it.
	UIDir string

	// CORSOrigins lists origins allowed to call the API from a browser, for a UI hosted elsewhere.
	CORSOrigins []string

	// Log receives RPC logs. Optional.
	Log *slog.Logger

	// Vault returns the handler (see NewVaultHandler) of a vault that is not the main one. Without it
	// only the main vault is served.
	Vault func(ctx context.Context, vault string) (http.Handler, error)
}

// NewVaultHandler mounts the services of one vault. It checks nothing about the caller: NewHTTPHandler
// does, and sends each request to the vault of who makes it.
func NewVaultHandler(h VaultHandlers, log *slog.Logger) http.Handler {
	ic := connect.WithInterceptors(loggingInterceptor(log))
	mux := http.NewServeMux()
	mux.Handle(gamevaultv1connect.NewGameServiceHandler(h.Games, ic))
	mux.Handle(gamevaultv1connect.NewSourceServiceHandler(h.Sources, ic))
	mux.Handle(gamevaultv1connect.NewSystemServiceHandler(h.System, ic))
	mux.Handle(gamevaultv1connect.NewProviderServiceHandler(h.MediaRPC, ic))
	mux.Handle(gamevaultv1connect.NewCoverServiceHandler(h.MediaRPC, ic))
	mux.Handle(gamevaultv1connect.NewLookupServiceHandler(h.MediaRPC, ic))
	mux.Handle(gamevaultv1connect.NewMetadataServiceHandler(h.MediaRPC, ic))
	mux.Handle(gamevaultv1connect.NewValuationServiceHandler(h.Valuation, ic))
	mux.Handle(gamevaultv1connect.NewFieldServiceHandler(h.Fields, ic))
	mux.Handle(gamevaultv1connect.NewHealthServiceHandler(h.Health, ic))
	mux.Handle(gamevaultv1connect.NewHomeServiceHandler(h.Home, ic))
	mux.Handle(gamevaultv1connect.NewCatalogServiceHandler(h.Catalog, ic))
	mux.Handle(gamevaultv1connect.NewNotificationServiceHandler(h.Notifications, ic))
	mux.Handle(gamevaultv1connect.NewOwnershipServiceHandler(h.Ownership, ic, connect.WithReadMaxBytes(ownershipMaxBytes)))
	mux.Handle("GET /media/covers/{id}", coverHandler(h.Covers))
	mux.Handle("GET /media/covers/{id}/{system...}", coverHandler(h.Covers))
	mux.Handle("GET /media/proxy", imageProxyHandler(h.Proxy))
	mux.Handle("GET /media/games/{id}/assets/{name}", gameAssetHandler(h.Assets))
	mux.Handle("POST /media/photos", photoUploadHandler(h.Photos))
	mux.Handle("GET /media/photos/{id}", photoHandler(h.Photos, false))
	mux.Handle("GET /media/photos/{id}/thumb", photoHandler(h.Photos, true))

	return mux
}

// isShared reports whether a path is served the same to everyone: the web UI, signing in and the logs.
// Anything else of the API belongs to a vault, so a new service is private to each user unless it is
// listed here.
func isShared(path string) bool {
	if isAPI(path) {
		return strings.HasPrefix(path, "/"+gamevaultv1connect.AuthServiceName+"/") ||
			strings.HasPrefix(path, "/"+gamevaultv1connect.LogServiceName+"/")
	}

	return !strings.HasPrefix(path, "/media/")
}

// NewHTTPHandler mounts the Connect services and, if configured, the web UI.
func NewHTTPHandler(h Handlers, opts Options) http.Handler {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	ic := connect.WithInterceptors(loggingInterceptor(log))
	shared := http.NewServeMux()
	shared.Handle(gamevaultv1connect.NewLogServiceHandler(h.Logs, ic))
	shared.Handle(gamevaultv1connect.NewAuthServiceHandler(h.Auth, ic))
	shared.Handle("GET "+ssoLoginPath, ssoLoginHandler(h.AuthService, log))
	shared.Handle("GET "+config.OIDCCallbackPath, ssoCallbackHandler(h.AuthService, log))

	if opts.UIDir != "" {
		shared.Handle("/", spa(opts.UIDir))
	}

	main := NewVaultHandler(h.VaultHandlers, log)

	handler := authMiddleware(h.AuthService, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isShared(r.URL.Path) {
			shared.ServeHTTP(w, r)
			return
		}

		p, ok := principalFrom(r.Context())
		if !ok { // the middleware already refused it: never fall back to somebody's vault
			denyUnauthenticated(w, r.URL.Path)
			return
		}

		if p.Vault == auth.MainVault {
			main.ServeHTTP(w, r)
			return
		}

		if opts.Vault == nil {
			http.Error(w, "this server has only the main vault", http.StatusNotFound)
			return
		}

		vault, err := opts.Vault(r.Context(), p.Vault)
		if err != nil {
			log.Error("opening a user's vault", "vault", p.Vault, "error", err)
			http.Error(w, "your catalog cannot be opened; the server log says why", http.StatusInternalServerError)

			return
		}

		vault.ServeHTTP(w, r)
	}))

	if len(opts.CORSOrigins) > 0 {
		handler = cors.New(cors.Options{
			AllowedOrigins: opts.CORSOrigins,
			AllowedMethods: connectcors.AllowedMethods(),
			// Only the configured origins may send the photo upload header (see photoUploadHeader).
			AllowedHeaders: append(connectcors.AllowedHeaders(), photoUploadHeader),
			ExposedHeaders: connectcors.ExposedHeaders(),
		}).Handler(handler)
	}

	return handler
}

// spa serves static files from dir and falls back to index.html for client-side routes.
// index.html is never cached so a new build is picked up on reload; Vite's assets are
// content-hashed, so they can be cached forever.
func spa(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(r.URL.Path, "/")))
		if info, err := os.Stat(p); err != nil || info.IsDir() {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(dir, "index.html"))

			return
		}

		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}

		files.ServeHTTP(w, r)
	})
}
