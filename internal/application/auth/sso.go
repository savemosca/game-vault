package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"gamevault/internal/domain/auth"
)

// IdentityProvider is the port of a single sign-on provider (OpenID Connect).
type IdentityProvider interface {
	// SignInURL returns the provider's page where the person signs in. The provider sends the
	// browser back with a code and the attempt's state.
	SignInURL(ctx context.Context, a SignInAttempt) (string, error)

	// Identify exchanges the code of an attempt for the person's verified identity.
	Identify(ctx context.Context, a SignInAttempt, code string) (auth.Identity, error)
}

// SignInAttempt holds the secrets that tie a provider's answer to the browser that asked for it. The
// browser keeps them between leaving for the provider and coming back.
type SignInAttempt struct {
	// State comes back with the browser, so an answer nobody here asked for is refused.
	State string

	// Nonce comes back inside the signed identity, so an identity cannot be replayed.
	Nonce string

	// Verifier proves to the provider that the code is exchanged by who asked for it (PKCE).
	Verifier string
}

// WithSingleSignOn lets the people that users or admins pick sign in through a provider (nobody by
// default); admins are also administrators. The name is what the sign-in button calls the provider.
func WithSingleSignOn(p IdentityProvider, name string, users, admins auth.AccessRule) Option {
	return func(s *Service) { s.sso, s.ssoName, s.ssoRule, s.admins = p, name, users, admins }
}

// StartSingleSignOn begins a sign-in with the provider: the address to send the browser to, and what
// it must keep until it comes back.
func (s *Service) StartSingleSignOn(ctx context.Context) (string, SignInAttempt, error) {
	if s.sso == nil {
		return "", SignInAttempt{}, auth.ErrSSOOff
	}

	var secrets [3]string

	for i := range secrets {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", SignInAttempt{}, err
		}

		secrets[i] = base64.RawURLEncoding.EncodeToString(buf)
	}

	a := SignInAttempt{
		State:    secrets[0],
		Nonce:    secrets[1],
		Verifier: secrets[2],
	}

	url, err := s.sso.SignInURL(ctx, a)
	if err != nil {
		return "", SignInAttempt{}, fmt.Errorf("reaching the single sign-on provider: %w", err)
	}

	return url, a, nil
}

// FinishSingleSignOn opens a session for the person the provider sent back with a code, creating their
// user the first time. Whether they are an administrator is decided again at every sign-in.
func (s *Service) FinishSingleSignOn(ctx context.Context, r auth.Request, a SignInAttempt, code string) (string, auth.Principal, error) {
	if s.sso == nil {
		return "", auth.Principal{}, auth.ErrSSOOff
	}

	id, err := s.sso.Identify(ctx, a, code)
	if err != nil {
		return "", auth.Principal{}, fmt.Errorf("%w (%w)", auth.ErrSSOFailed, err)
	}

	if !s.ssoRule.Allows(id) && !s.admins.Allows(id) {
		s.log.Warn("single sign-on refused: the account is not allowed", "subject", id.Subject, "client", r.ClientIP.String())
		return "", auth.Principal{}, auth.ErrSSONotAllowed
	}

	u, err := s.ssoUser(ctx, id)
	if err != nil {
		return "", auth.Principal{}, err
	}

	_ = s.repo.DeleteExpiredSessions(ctx, s.now()) // housekeeping: signing in does not depend on it

	s.log.Info("signed in with single sign-on", "username", u.Username, "admin", u.Admin)

	return s.newSession(ctx, u, r)
}

// ssoUser returns the user of a person the access rules let in, up to date with their role.
func (s *Service) ssoUser(ctx context.Context, id auth.Identity) (auth.User, error) {
	s.creating.Lock()
	defer s.creating.Unlock()

	admin := s.admins.Allows(id)

	u, err := s.repo.UserBySSOID(ctx, id.ID())
	if err == nil {
		// Without a rule for administrators, the owner is the only one.
		if s.admins.Empty() {
			admin = u.Vault == auth.MainVault
		}

		if u.Admin == admin {
			return u, nil
		}

		u.Admin, u.UpdatedAt = admin, s.now()

		return u, s.repo.SaveUser(ctx, u)
	}

	if !errors.Is(err, auth.ErrNotFound) {
		return auth.User{}, err
	}

	owner, err := s.repo.Owner(ctx)

	switch {
	case errors.Is(err, auth.ErrNotFound) && (admin || s.admins.Empty()):
		u = auth.NewOwner("", "", s.now())
	case err != nil && !errors.Is(err, auth.ErrNotFound):
		return auth.User{}, err
	case err == nil && admin && owner.SSOID == "":
		// The owner used a password until now. Only an administrator may take over their catalog
		// and store sessions: anyone else gets a vault of their own.
		owner.SSOID, owner.Admin, owner.UpdatedAt = id.ID(), true, s.now()
		s.log.Info("the owner now signs in with single sign-on", "username", owner.Username)

		return owner, s.repo.SaveUser(ctx, owner)
	default:
		u = auth.NewUser("", s.now())
		u.Admin = admin
	}

	u.SSOID = id.ID()

	if u.Username, err = s.freeName(ctx, id.Username()); err != nil {
		return auth.User{}, err
	}

	if err := s.repo.SaveUser(ctx, u); err != nil {
		return auth.User{}, err
	}

	s.log.Info("user created by single sign-on", "username", u.Username, "admin", u.Admin)

	return u, nil
}

// freeName returns the name, with a number when another user has it.
func (s *Service) freeName(ctx context.Context, name string) (string, error) {
	for i := 1; ; i++ {
		candidate := auth.NumberedUsername(name, i)

		err := s.nameFree(ctx, candidate)
		if err == nil || !errors.Is(err, auth.ErrUsernameTaken) {
			return candidate, err
		}
	}
}
