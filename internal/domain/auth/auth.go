// Package auth holds access control: who may use Game Vault and how they are recognized.
//
// Users sign in with a password or through a single sign-on provider (see Identity). Each has a vault
// of their own: catalog, sources and settings. The owner's is the main one, also served to trusted
// networks. Authentication is either required for everyone, or not
// required for requests from trusted networks (by default only this computer). Requests that
// come through a proxy, or that name the server by a host name instead of an address, never count
// as coming from a trusted network.
package auth

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"gamevault/internal/domain/errkind"
)

// Errors returned by the auth use cases. Callers match them with errors.Is; their kind (errkind)
// tells adapters which status to answer with.
var (
	ErrUnauthenticated = errkind.New(errkind.Unauthenticated, "authentication required")
	ErrBadCredentials  = errkind.New(errkind.Unauthenticated, "wrong username or password")
	ErrNotFound        = errkind.New(errkind.NotFound, "not found")
	ErrSetupDone       = errkind.New(errkind.AlreadyExists, "a user already exists")
	ErrSetupNotTrusted = errkind.New(errkind.PermissionDenied, "the user can only be created from a trusted network (by default, the computer running Game Vault; in Docker, your local network)")
	ErrTooManyAttempts = errkind.New(errkind.Exhausted, "too many failed attempts; wait a few minutes")
	ErrSSOOff          = errkind.New(errkind.Precondition, "single sign-on is not configured")
	ErrSSOFailed       = errkind.New(errkind.Unauthenticated, "the single sign-on provider did not confirm who you are; try again")
	ErrSSONotAllowed   = errkind.New(errkind.PermissionDenied, "this account is not allowed to use Game Vault")
	ErrUsernameTaken   = errkind.New(errkind.AlreadyExists, "another user has that name; choose another")
	ErrSSOOnly         = errkind.New(errkind.Invalid, "you sign in with single sign-on: this account cannot have a password")
	ErrLockout         = errkind.New(errkind.Precondition, "create a user before making authentication required, or you would lock yourself out")
)

func invalid(format string, args ...any) error { return errkind.Invalidf(format, args...) }

// Request is what is known about who sent an HTTP request. Adapters fill it in.
type Request struct {
	// ClientIP is the TCP peer's address.
	ClientIP netip.Addr

	// HostIsAddress reports that the Host header is an IP address or "localhost", not a name. A trusted
	// network only counts in that case, so a malicious website cannot reach Game Vault through
	// DNS rebinding (its own name pointing at this machine) and use the network's trust.
	HostIsAddress bool

	// Forwarded reports that the request carries proxy headers (X-Forwarded-For, Forwarded, X-Real-IP).
	// Behind a proxy the peer is the proxy, not the caller, so the network is not trusted.
	Forwarded    bool
	SessionToken string
	HTTPS        bool
	UserAgent    string
}

// Authentication says when a password is needed.
type Authentication string

const (
	// AuthRequired means everyone signs in.
	AuthRequired Authentication = "required"

	// AuthTrustedNetworks lets requests from trusted networks get in without signing in.
	AuthTrustedNetworks Authentication = "trusted_networks"
)

// CertificateValidation says when the HTTPS certificates of the services Game Vault connects to
// (stores, providers) are checked.
type CertificateValidation string

// Values of CertificateValidation, from strict to fully off.
const (
	CertsEnabled       CertificateValidation = "enabled"
	CertsLocalDisabled CertificateValidation = "local_disabled"
	CertsDisabled      CertificateValidation = "disabled"
)

// Settings controls access to Game Vault and its outgoing connections.
type Settings struct {
	Authentication Authentication

	// TrustedNetworks are CIDR prefixes ("192.168.1.0/24") or single addresses.
	TrustedNetworks       []string
	CertificateValidation CertificateValidation
}

// defaultTrustedNetworks is this computer only.
var defaultTrustedNetworks = []string{"127.0.0.0/8", "::1/128"}

// DefaultTrustedNetworks returns the networks trusted out of the box: this computer only (a copy:
// callers cannot widen the default for everyone else).
func DefaultTrustedNetworks() []string { return slices.Clone(defaultTrustedNetworks) }

// DefaultSettings returns the out-of-the-box settings: no password needed on this computer,
// certificates checked.
func DefaultSettings() Settings {
	return Settings{
		Authentication:        AuthTrustedNetworks,
		TrustedNetworks:       DefaultTrustedNetworks(),
		CertificateValidation: CertsEnabled,
	}
}

// parsePrefix accepts "10.0.0.0/8", "192.168.1.20" (one address) and IPv6 forms.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}

	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}

	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Normalize validates the settings: known modes, valid networks (canonical, unique, sorted).
func (s Settings) Normalize() (Settings, error) {
	switch s.Authentication {
	case AuthRequired, AuthTrustedNetworks:
	case "":
		s.Authentication = AuthTrustedNetworks
	default:
		return s, invalid("unknown authentication mode %q", s.Authentication)
	}

	switch s.CertificateValidation {
	case CertsEnabled, CertsLocalDisabled, CertsDisabled:
	case "":
		s.CertificateValidation = CertsEnabled
	default:
		return s, invalid("unknown certificate validation %q", s.CertificateValidation)
	}

	var nets []string

	for _, n := range s.TrustedNetworks {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}

		p, err := parsePrefix(n)
		if err != nil {
			return s, invalid("%q is not a network (e.g. 192.168.1.0/24) or an address", n)
		}

		if p.Bits() == 0 {
			return s, invalid("%q would trust every address on the internet", n)
		}

		if c := p.String(); !slices.Contains(nets, c) {
			nets = append(nets, c)
		}
	}

	slices.Sort(nets)
	s.TrustedNetworks = nets

	return s, nil
}

// Trusts reports whether the request comes straight from a trusted network.
func (s Settings) Trusts(r Request) bool {
	return !r.Forwarded && r.HostIsAddress && s.Contains(r.ClientIP)
}

// Contains reports whether ip is in one of the trusted networks.
func (s Settings) Contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}

	ip = ip.Unmap()
	for _, n := range s.TrustedNetworks {
		if p, err := parsePrefix(n); err == nil && p.Contains(ip) {
			return true
		}
	}

	return false
}

// Method says how a principal was recognized.
type Method string

// Values of Method.
const (
	MethodTrusted Method = "trusted" // from a trusted network, no sign-in
	MethodSession Method = "session" // signed in, with the password or single sign-on
	MethodToken   Method = "token"   // an access token: it may only look up what the user owns
)

// Principal is an authenticated caller.
type Principal struct {
	Method Method

	// Name is the username (session) or "trusted network".
	Name   string
	UserID string // session only

	// Vault is whose catalog the caller works on: MainVault or a User.Vault.
	Vault string

	// Admin reports that the caller may change the server's settings and read its logs.
	Admin bool

	// TokenID is the access token's id (token only).
	TokenID string
}

// MainVault is the vault of the owner, the first user.
const MainVault = ""

// User is an account.
type User struct {
	ID       string
	Username string

	// Vault is MainVault for the owner, and the user's ID for everyone else.
	Vault string

	// Admin reports that the user may change the server's settings and read its logs.
	Admin bool

	// SSOID is who the user is at the single sign-on provider (Identity.ID), empty when they never
	// signed in with it.
	SSOID string

	// PasswordHash is empty when the user was created by single sign-on and set no password.
	PasswordHash string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// HasPassword reports whether the user can sign in with a password.
func (u User) HasPassword() bool { return u.PasswordHash != "" }

// maxUsername is the longest username, in characters; reUsername repeats it.
const maxUsername = 32

var reUsername = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)

// ValidateCredentials checks a new username and password.
func ValidateCredentials(username, password string) error {
	if !reUsername.MatchString(username) {
		return invalid("username must be 3-32 letters, digits, dots, dashes or underscores")
	}

	return ValidatePassword(password)
}

// Password length limits. Only new passwords are checked against them: signing in compares with
// the stored hash, so a password set under older limits keeps working.
const (
	// minPasswordChars is the shortest password, in characters (runes), as the error says.
	minPasswordChars = 8

	// maxPasswordBytes is bcrypt's limit: it refuses to hash more than 72 bytes. In characters
	// that is 72 in plain ASCII, fewer when the password has accented letters (2 bytes each in
	// UTF-8) or emoji (4 bytes).
	maxPasswordBytes = 72
)

// ValidatePassword checks a new password.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < minPasswordChars {
		return invalid("password must have at least %d characters", minPasswordChars)
	}

	if len(password) > maxPasswordBytes {
		return invalid("password must have at most %d characters, fewer with accented letters or emoji",
			maxPasswordBytes)
	}

	return nil
}

// NewOwner creates the owner, an administrator with the main vault, from an already hashed password
// (or an empty hash for a user without one).
func NewOwner(username, hash string, now time.Time) User {
	u := NewUser(username, now)
	u.Vault, u.Admin, u.PasswordHash = MainVault, true, hash

	return u
}

// NewUser creates a user without a password, with a vault of their own.
func NewUser(username string, now time.Time) User {
	id := uuid.Must(uuid.NewV7()).String()

	return User{
		ID:        id,
		Username:  username,
		Vault:     id,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

// Session is a logged-in browser. Only a hash of the token is stored.
type Session struct {
	TokenHash  string
	UserID     string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
	UserAgent  string
}

// Expired reports whether the session can no longer be used.
func (s Session) Expired(now time.Time) bool { return !now.Before(s.ExpiresAt) }

// Repository is the persistence port for users and sessions.
type Repository interface {
	// Users returns every user, oldest first.
	Users(ctx context.Context) ([]User, error)

	// UserByUsername returns the user with that username, or ErrNotFound.
	UserByUsername(ctx context.Context, username string) (User, error)

	// UserByID returns the user with that id, or ErrNotFound.
	UserByID(ctx context.Context, id string) (User, error)

	// UserBySSOID returns the user with that id at the single sign-on provider, or ErrNotFound.
	UserBySSOID(ctx context.Context, id string) (User, error)

	// Owner returns the user of the main vault, or ErrNotFound when none was created yet.
	Owner(ctx context.Context) (User, error)

	// SaveUser creates or updates a user.
	SaveUser(ctx context.Context, u User) error

	// Session returns the session with that token hash, or ErrNotFound.
	Session(ctx context.Context, tokenHash string) (Session, error)

	// SaveSession creates a session.
	SaveSession(ctx context.Context, s Session) error

	// TouchSession records when a session was last used. A session deleted meanwhile stays deleted.
	TouchSession(ctx context.Context, tokenHash string, at time.Time) error

	// DeleteSession removes one session (signing out).
	DeleteSession(ctx context.Context, tokenHash string) error

	// DeleteUserSessions removes every session of a user, e.g. after a password change.
	DeleteUserSessions(ctx context.Context, userID string) error

	// DeleteExpiredSessions removes the sessions that expired before now.
	DeleteExpiredSessions(ctx context.Context, now time.Time) error

	// AccessTokens returns the access tokens of a vault, newest first.
	AccessTokens(ctx context.Context, vault string) ([]AccessToken, error)

	// AccessTokenByHash returns the access token whose secret has that hash, or ErrNotFound.
	AccessTokenByHash(ctx context.Context, hash string) (AccessToken, error)

	// SaveAccessToken creates an access token.
	SaveAccessToken(ctx context.Context, t AccessToken) error

	// TouchAccessToken records when an access token was last used.
	TouchAccessToken(ctx context.Context, id string, at time.Time) error

	// DeleteAccessToken removes an access token of a vault (revoking it), or returns ErrNotFound.
	DeleteAccessToken(ctx context.Context, vault, id string) error
}

// SettingsRepository is the persistence port for the security settings.
type SettingsRepository interface {
	// Auth returns the saved security settings, or DefaultSettings when none were saved.
	Auth(ctx context.Context) (Settings, error)

	// SaveAuth stores the security settings.
	SaveAuth(ctx context.Context, s Settings) error
}
