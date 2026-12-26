// Package auth implements the access control use cases.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	gosync "sync"
	"time"

	"gamevault/internal/application/events"
	"gamevault/internal/application/port"
	"gamevault/internal/domain/auth"
	"gamevault/internal/domain/event"
)

// Hasher is the port that hashes and verifies passwords.
type Hasher interface {
	// Hash returns the stored form of a password.
	Hash(password string) (string, error)

	// Verify reports whether password matches a hash made by Hash.
	Verify(hash, password string) bool
}

// CertificatePolicy is the port that applies the certificate validation setting to Game Vault's
// outgoing HTTPS connections (stores, providers).
type CertificatePolicy interface {
	// SetCertificateValidation applies the setting to every outgoing connection from now on.
	SetCertificateValidation(auth.CertificateValidation)
}

const (
	sessionTTL      = 30 * 24 * time.Hour
	touchEvery      = time.Hour   // how often a session's last-seen time is written
	tokenTouchEvery = time.Minute // how often an access token's last use is written
	maxFailures     = 10          // failed logins allowed per window
	failureWindow   = 15 * time.Minute

	// failuresToTell failed sign-ins from one address within alertWindow are published, once.
	failuresToTell = 3
	alertWindow    = time.Hour
)

// Status describes the caller's situation, for the UI to decide what to show.
type Status struct {
	Principal *auth.Principal

	// SetupRequired reports that the owner does not exist yet.
	SetupRequired bool

	// CanSetup reports that the owner does not exist and the caller is on a trusted network.
	CanSetup bool

	// Trusted reports that the request comes straight from a trusted network.
	Trusted bool

	// SSOName is the single sign-on provider's name for the sign-in button, empty when it is off.
	SSOName string
}

// Service exposes the auth use cases.
type Service struct {
	repo     auth.Repository
	settings auth.SettingsRepository
	hash     Hasher
	certs    CertificatePolicy
	now      port.Clock
	log      *slog.Logger

	// dummyHash is verified when the username does not exist or has no password, so the answer
	// takes as long as for a real user and does not reveal which usernames exist.
	dummyHash string

	// logins counts failed password sign-ins and tokens unknown access tokens. They are apart so
	// a flood of junk tokens never locks the owner out of signing in, and wrong passwords never
	// stop a valid token (nor do junk tokens: a valid one is always served).
	logins failureLog
	tokens failureLog

	// alerts counts failed sign-ins per client address, to publish repeated ones.
	alerts addressFailures

	events events.Publisher

	// sso is the single sign-on provider, nil when it is off; ssoName and ssoRule go with it.
	sso     IdentityProvider
	ssoName string
	ssoRule auth.AccessRule
	admins  auth.AccessRule

	// creating is held while a user is looked for and created, so two first sign-ins at once cannot
	// both become the owner or take the same name.
	creating gosync.Mutex
}

// failureLog throttles one kind of credential: after maxFailures failures within failureWindow
// the caller refuses attempts until the oldest failure leaves the window. Password sign-in
// refuses every attempt, right or wrong; access tokens refuse only unknown ones.
type failureLog struct {
	mu       gosync.Mutex
	failures []time.Time
}

func (l *failureLog) throttled(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-failureWindow)
	l.failures = slices.DeleteFunc(l.failures, func(t time.Time) bool { return t.Before(cutoff) })

	return len(l.failures) >= maxFailures
}

func (l *failureLog) record(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.failures = append(l.failures, now)
}

// addressFailures counts failed sign-ins per client address in windows of alertWindow, each
// starting at its first failure. Only addresses with a window still open are kept, so a stream of
// attempts from many addresses cannot grow it past an hour's worth.
type addressFailures struct {
	mu      gosync.Mutex
	windows map[netip.Addr]event.FailedLogins
}

// record counts a failure from addr at now and returns its window as it stands.
func (a *addressFailures) record(addr netip.Addr, now time.Time) event.FailedLogins {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.windows == nil {
		a.windows = map[netip.Addr]event.FailedLogins{}
	}

	maps.DeleteFunc(a.windows, func(_ netip.Addr, w event.FailedLogins) bool { return !now.Before(w.First.Add(alertWindow)) })

	w, ok := a.windows[addr]
	if !ok {
		w = event.FailedLogins{
			Address: addr.String(),
			First:   now,
		}
	}

	w.Count++
	w.Last = now
	a.windows[addr] = w

	return w
}

// Option configures NewService.
type Option func(*Service)

// WithEvents sets the publisher told about repeated failed sign-ins (none by default: events.Nop).
func WithEvents(p events.Publisher) Option { return func(s *Service) { s.events = p } }

// NewService builds the service. It takes the clock and the hasher as parameters so tests control time
// and avoid slow password hashing. Options: WithEvents, WithSingleSignOn.
func NewService(repo auth.Repository, settings auth.SettingsRepository, hash Hasher, certs CertificatePolicy, now port.Clock,
	log *slog.Logger, opts ...Option) *Service {
	dummy, _ := hash.Hash("timing-equalizer-not-a-password")

	s := &Service{
		repo:      repo,
		settings:  settings,
		hash:      hash,
		certs:     certs,
		now:       now,
		log:       log,
		dummyHash: dummy,
		events:    events.Nop{},
	}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// Init applies the saved settings that act outside requests (certificate validation). Call it on
// start-up.
func (s *Service) Init(ctx context.Context) error {
	settings, err := s.settings.Auth(ctx)
	if err != nil {
		return err
	}

	s.certs.SetCertificateValidation(settings.CertificateValidation)

	return nil
}

// ResetAuthentication makes authentication not required on trusted networks again: the way back
// in when the password is forgotten while authentication is required (a start-up flag).
func (s *Service) ResetAuthentication(ctx context.Context) error {
	settings, err := s.settings.Auth(ctx)
	if err != nil {
		return err
	}

	settings.Authentication = auth.AuthTrustedNetworks
	if len(settings.TrustedNetworks) == 0 {
		settings.TrustedNetworks = auth.DefaultTrustedNetworks()
	}

	s.log.Warn("authentication reset: no password needed from trusted networks", "trusted_networks", settings.TrustedNetworks)

	return s.settings.SaveAuth(ctx, settings)
}

// Authenticate recognizes the caller: a valid session, or a trusted network when authentication
// is not required there.
func (s *Service) Authenticate(ctx context.Context, r auth.Request) (auth.Principal, error) {
	if p, ok := s.fromSession(ctx, r); ok {
		return p, nil
	}

	settings, err := s.settings.Auth(ctx)
	if err != nil {
		return auth.Principal{}, err
	}

	trusted, err := s.trusts(ctx, settings, r)
	if err != nil {
		return auth.Principal{}, err
	}

	if trusted && settings.Authentication == auth.AuthTrustedNetworks {
		return auth.Principal{
			Method: auth.MethodTrusted,
			Name:   "trusted network",
			Vault:  auth.MainVault,
			Admin:  true,
		}, nil
	}

	return auth.Principal{}, auth.ErrUnauthenticated
}

func (s *Service) fromSession(ctx context.Context, r auth.Request) (auth.Principal, bool) {
	if r.SessionToken == "" {
		return auth.Principal{}, false
	}

	sess, err := s.repo.Session(ctx, auth.HashToken(r.SessionToken))

	now := s.now()
	if err != nil || sess.Expired(now) {
		return auth.Principal{}, false
	}

	u, err := s.repo.UserByID(ctx, sess.UserID)
	if err != nil {
		return auth.Principal{}, false
	}

	if now.Sub(sess.LastSeenAt) > touchEvery {
		sess.LastSeenAt = now
		if err := s.repo.TouchSession(ctx, sess.TokenHash, now); err != nil {
			s.log.Warn("touching session", "error", err)
		}
	}

	return sessionPrincipal(u), true
}

func sessionPrincipal(u auth.User) auth.Principal {
	return auth.Principal{
		Method: auth.MethodSession,
		Name:   u.Username,
		UserID: u.ID,
		Vault:  u.Vault,
		Admin:  u.Admin,
	}
}

// hasOwner reports whether the owner exists.
func (s *Service) hasOwner(ctx context.Context) (bool, error) {
	_, err := s.repo.Owner(ctx)
	if errors.Is(err, auth.ErrNotFound) {
		return false, nil
	}

	return err == nil, err
}

// trusts reports whether the request comes from a trusted network, which only counts while the owner is
// the only user. Being on a network does not tell users apart: anyone else there would be taken for the
// owner, and so would a request that Game Vault makes to itself for another user.
func (s *Service) trusts(ctx context.Context, settings auth.Settings, r auth.Request) (bool, error) {
	if !settings.Trusts(r) {
		return false, nil
	}

	users, err := s.repo.Users(ctx)
	if err != nil {
		return false, err
	}

	return !slices.ContainsFunc(users, func(u auth.User) bool { return u.Vault != auth.MainVault }), nil
}

// ssoOnly reports whether the user must sign in with single sign-on: a password would outlive what the
// provider says of them (their groups, their account). The owner may have one, to get in without it.
func (s *Service) ssoOnly(u auth.User) bool {
	return s.sso != nil && u.SSOID != "" && u.Vault != auth.MainVault
}

// Users returns every user, oldest first.
func (s *Service) Users(ctx context.Context) ([]auth.User, error) { return s.repo.Users(ctx) }

func (s *Service) trusted(ctx context.Context, r auth.Request) (bool, error) {
	settings, err := s.settings.Auth(ctx)
	if err != nil {
		return false, err
	}

	return s.trusts(ctx, settings, r)
}

// Status reports who the caller is and whether first-time setup is possible.
func (s *Service) Status(ctx context.Context, r auth.Request) (Status, error) {
	owned, err := s.hasOwner(ctx)
	if err != nil {
		return Status{}, err
	}

	trusted, err := s.trusted(ctx, r)
	if err != nil {
		return Status{}, err
	}

	st := Status{
		SetupRequired: !owned,
		CanSetup:      !owned && trusted,
		Trusted:       trusted,
		SSOName:       s.ssoName,
	}
	if p, err := s.Authenticate(ctx, r); err == nil {
		st.Principal = &p
	} else if !errors.Is(err, auth.ErrUnauthenticated) {
		return st, err
	}

	return st, nil
}

// Setup creates the owner. Only allowed from a trusted network, so nobody else can claim an empty
// installation. Returns a session token.
func (s *Service) Setup(ctx context.Context, r auth.Request, username, password string) (string, auth.Principal, error) {
	if ok, err := s.trusted(ctx, r); err != nil {
		return "", auth.Principal{}, err
	} else if !ok {
		return "", auth.Principal{}, auth.ErrSetupNotTrusted
	}

	s.creating.Lock()
	defer s.creating.Unlock()

	if owned, err := s.hasOwner(ctx); err != nil {
		return "", auth.Principal{}, err
	} else if owned {
		return "", auth.Principal{}, auth.ErrSetupDone
	}

	if err := auth.ValidateCredentials(username, password); err != nil {
		return "", auth.Principal{}, err
	}

	if err := s.nameFree(ctx, username); err != nil {
		return "", auth.Principal{}, err
	}

	hash, err := s.hash.Hash(password)
	if err != nil {
		return "", auth.Principal{}, err
	}

	u := auth.NewOwner(username, hash, s.now())
	if err := s.repo.SaveUser(ctx, u); err != nil {
		return "", auth.Principal{}, err
	}

	s.log.Info("user created", "username", username)

	return s.newSession(ctx, u, r)
}

// nameFree returns ErrUsernameTaken when a user already has the name.
func (s *Service) nameFree(ctx context.Context, username string) error {
	_, err := s.repo.UserByUsername(ctx, username)
	if errors.Is(err, auth.ErrNotFound) {
		return nil
	}

	if err != nil {
		return err
	}

	return auth.ErrUsernameTaken
}

// Login checks credentials and opens a session. Failed attempts are throttled globally.
func (s *Service) Login(ctx context.Context, r auth.Request, username, password string) (string, auth.Principal, error) {
	if s.logins.throttled(s.now()) {
		return "", auth.Principal{}, auth.ErrTooManyAttempts
	}

	u, err := s.repo.UserByUsername(ctx, username)

	usable := err == nil && u.HasPassword() && !s.ssoOnly(u)

	ok := usable && s.hash.Verify(u.PasswordHash, password)
	if errors.Is(err, auth.ErrNotFound) || (err == nil && !usable) {
		s.hash.Verify(s.dummyHash, password)
	} else if err != nil {
		return "", auth.Principal{}, err
	}

	if !ok {
		now := s.now()
		s.logins.record(now)
		s.log.Warn("failed login", "username", username, "client", r.ClientIP.String())

		// Told once per window, at the failure that reaches the count.
		if w := s.alerts.record(r.ClientIP, now); w.Count == failuresToTell {
			s.events.Publish(ctx, event.New(event.KindFailedLogins, now, w))
		}

		return "", auth.Principal{}, auth.ErrBadCredentials
	}

	_ = s.repo.DeleteExpiredSessions(ctx, s.now())

	return s.newSession(ctx, u, r)
}

func (s *Service) newSession(ctx context.Context, u auth.User, r auth.Request) (string, auth.Principal, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", auth.Principal{}, err
	}

	token := base64.RawURLEncoding.EncodeToString(buf)
	now := s.now()
	err := s.repo.SaveSession(ctx, auth.Session{
		TokenHash:  auth.HashToken(token),
		UserID:     u.ID,
		CreatedAt:  now,
		ExpiresAt:  now.Add(sessionTTL),
		LastSeenAt: now,
		UserAgent:  truncate(r.UserAgent, 200),
	})

	return token, sessionPrincipal(u), err
}

// SessionTTL is how long a login lasts; adapters use it for the cookie lifetime.
func SessionTTL() time.Duration { return sessionTTL }

// Logout ends the session of the given token (no-op when there is none).
func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}

	return s.repo.DeleteSession(ctx, auth.HashToken(token))
}

// CreateAccessToken creates an access token named name for the caller's vault and returns it with its secret. The
// secret is shown once and never stored: only its hash is.
func (s *Service) CreateAccessToken(ctx context.Context, p auth.Principal, name string) (auth.AccessToken, string, error) {
	random := make([]byte, auth.TokenBytes)
	if _, err := rand.Read(random); err != nil {
		return auth.AccessToken{}, "", err
	}

	t, secret, err := auth.NewAccessToken(p.Vault, name, random, s.now())
	if err != nil {
		return auth.AccessToken{}, "", err
	}

	if err := s.repo.SaveAccessToken(ctx, t); err != nil {
		return auth.AccessToken{}, "", err
	}

	s.log.Info("access token created", "name", t.Name)

	return t, secret, nil
}

// AccessTokens lists the access tokens of the caller's vault, newest first.
func (s *Service) AccessTokens(ctx context.Context, p auth.Principal) ([]auth.AccessToken, error) {
	return s.repo.AccessTokens(ctx, p.Vault)
}

// RevokeAccessToken deletes an access token of the caller's vault: the next request that carries it is refused.
func (s *Service) RevokeAccessToken(ctx context.Context, p auth.Principal, id string) error {
	if err := s.repo.DeleteAccessToken(ctx, p.Vault, id); err != nil {
		return err
	}

	s.log.Info("access token revoked", "id", id)

	return nil
}

// AuthenticateToken recognizes a caller by an access token. The token is looked up by its hash
// first, so a valid token is always served: a flood of junk tokens can never keep the owner's
// extension out, and the lookup by hash leaks no timing. Only unknown tokens are throttled, like
// wrong passwords but counted apart from them, so password sign-in is unaffected; while the
// throttling is on, an unknown token is told to wait and is neither counted nor logged again.
// The token is looked up on every request, so revoking one takes effect at once; its last use is
// kept to the minute and written at most once a minute.
func (s *Service) AuthenticateToken(ctx context.Context, r auth.Request, secret string) (auth.Principal, error) {
	t, err := s.repo.AccessTokenByHash(ctx, auth.HashToken(secret))
	if errors.Is(err, auth.ErrNotFound) {
		if s.tokens.throttled(s.now()) {
			return auth.Principal{}, auth.ErrTooManyAttempts
		}

		s.tokens.record(s.now())
		s.log.Warn("unknown access token", "client", r.ClientIP.String()) // never log the token, nor its hash

		return auth.Principal{}, auth.ErrUnauthenticated
	}

	if err != nil {
		return auth.Principal{}, err
	}

	// A token does not outlive its user.
	if t.Vault != auth.MainVault {
		if _, err := s.repo.UserByID(ctx, t.Vault); errors.Is(err, auth.ErrNotFound) {
			return auth.Principal{}, auth.ErrUnauthenticated
		} else if err != nil {
			return auth.Principal{}, err
		}
	}

	if at := s.now().Truncate(tokenTouchEvery); at.After(t.LastUsedAt) {
		if err := s.repo.TouchAccessToken(ctx, t.ID, at); err != nil {
			s.log.Warn("recording access token use", "error", err)
		}
	}

	return auth.Principal{
		Method:  auth.MethodToken,
		Name:    t.Name,
		TokenID: t.ID,
		Vault:   t.Vault,
	}, nil
}

// ChangePassword sets a new password, and optionally a new username. Signed-in users must give
// the current password; from a trusted network it can be reset without it (the recovery path if
// you forget it). Other sessions are closed.
func (s *Service) ChangePassword(ctx context.Context, p auth.Principal, username, current, next string) error {
	if err := auth.ValidatePassword(next); err != nil {
		return err
	}

	var (
		u   auth.User
		err error
	)

	// Held from the read to the write, so a role changed by a sign-in meanwhile is not undone.
	s.creating.Lock()
	defer s.creating.Unlock()

	switch p.Method {
	case auth.MethodSession:
		u, err = s.repo.UserByID(ctx, p.UserID)
		if err != nil {
			return err
		}

		// A user created by single sign-on has no password yet: the session is enough to set one.
		if u.HasPassword() && !s.hash.Verify(u.PasswordHash, current) {
			return auth.ErrBadCredentials
		}
	case auth.MethodTrusted:
		u, err = s.repo.Owner(ctx)
		if err != nil {
			return err
		}
	default:
		return auth.ErrUnauthenticated
	}

	if s.ssoOnly(u) {
		return auth.ErrSSOOnly
	}

	if username = strings.TrimSpace(username); username != "" && username != u.Username {
		if err := auth.ValidateCredentials(username, next); err != nil {
			return err
		}

		// Only the letters' case may change without the name being somebody else's.
		if !strings.EqualFold(username, u.Username) {
			if err := s.nameFree(ctx, username); err != nil {
				return err
			}
		}

		u.Username = username
	}

	hash, err := s.hash.Hash(next)
	if err != nil {
		return err
	}

	u.PasswordHash, u.UpdatedAt = hash, s.now()
	if err := s.repo.SaveUser(ctx, u); err != nil {
		return err
	}

	return s.repo.DeleteUserSessions(ctx, u.ID)
}

// SSOOnly reports whether the user cannot have a password.
func (s *Service) SSOOnly(u auth.User) bool { return s.ssoOnly(u) }

// User returns the caller's user: the signed-in one, or the owner for a trusted network
// (auth.ErrNotFound when none was created yet).
func (s *Service) User(ctx context.Context, p auth.Principal) (auth.User, error) {
	if p.Method == auth.MethodSession {
		return s.repo.UserByID(ctx, p.UserID)
	}

	return s.repo.Owner(ctx)
}

// Settings returns the security settings.
func (s *Service) Settings(ctx context.Context) (auth.Settings, error) { return s.settings.Auth(ctx) }

// UpdateSettings validates and saves the security settings. Requiring authentication needs the
// owner to exist, so the owner cannot lock themselves out.
func (s *Service) UpdateSettings(ctx context.Context, in auth.Settings) (auth.Settings, error) {
	in, err := in.Normalize()
	if err != nil {
		return in, err
	}

	if in.Authentication == auth.AuthRequired {
		owned, err := s.hasOwner(ctx)
		if err != nil {
			return in, err
		}

		if !owned {
			return in, auth.ErrLockout
		}
	}

	if err := s.settings.SaveAuth(ctx, in); err != nil {
		return in, err
	}

	s.certs.SetCertificateValidation(in.CertificateValidation)
	s.log.Info("security settings saved", "authentication", in.Authentication, "trusted_networks", in.TrustedNetworks,
		"certificate_validation", in.CertificateValidation)

	return in, nil
}

// ThrottleWindow is how long failed attempts count; adapters use it as the longest wait to
// announce (Retry-After).
func ThrottleWindow() time.Duration { return failureWindow }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}

	return s
}
