// Package nintendo implements the Nintendo eShop source provider. Nintendo has no public library API,
// so it signs in like the Nintendo Store app does, the way nintendo-go and Nexorious work:
//
//  1. the user opens the sign-in link, signs in and copies the link of the "Select this person" button,
//     which only the app could open;
//  2. the code in it is exchanged for a session token, which lasts two years and is not replaced;
//  3. scans exchange the session token for an ID token (15 minutes) and read the account's virtual
//     game cards, Nintendo's name for the digital Switch and Switch 2 games it owns, from the GraphQL
//     API behind accounts.nintendo.com/portal/vgcs.
//
// It only reads: no card is loaded, lent or hidden.
package nintendo

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	gosync "sync"
	"time"

	"gamevault/internal/adapters/outbound/apiclient"
	"gamevault/internal/adapters/outbound/oauthsession"
	"gamevault/internal/domain/errkind"
	"gamevault/internal/domain/game"
	"gamevault/internal/domain/schema"
	"gamevault/internal/domain/source"
)

// Type is the source type id of Nintendo Accounts.
const Type source.Type = "nintendo"

const (
	settingLink    = "login_link"
	settingSession = "session"

	// The Nintendo Store app's public client.
	clientID    = "5c38e31cd085304b"
	redirectURI = "npf" + clientID + "://auth"
	scope       = "openid user user.mii user.email user.links[].id"
	grantType   = "urn:ietf:params:oauth:grant-type:jwt-bearer-session-token"

	// appUserAgent is what the app sends to the account endpoints.
	appUserAgent = "com.nintendo.znej/3.0.3 (iOS/26.0.1)"

	// portalKey names the virtual game cards page to its API. Every visitor's browser gets the same one.
	portalKey = "cb610bc1048f7abce1a9a81a5cdb9b63b2add68c8bf5a4616e5eb8ea27b9e7ba" //nolint:gosec // public, not a secret

	defaultAccountsURL = "https://accounts.nintendo.com/connect/1.0.0"
	defaultCardsURL    = "https://wb.lp1.savanna.srv.nintendo.net/graphql"

	// The page's own shop, language and page size. Titles come in English, the language covers and
	// sheets are found by.
	shopID      = 3
	language    = "en"
	nasLanguage = "en-US"
	pageSize    = 300
	maxPages    = 100
)

var (
	// ErrNoCredentials means there is neither a stored session nor a link to start one.
	ErrNoCredentials = errkind.New(errkind.Invalid, "nintendo: open the sign-in link, sign in and paste the link of the \"Select this person\" button (see the help below the field)")

	// ErrNotTheLink means what was pasted is not the button's link.
	ErrNotTheLink = errkind.New(errkind.Invalid, "nintendo: that is not the link of the \"Select this person\" button: right-click the button, copy its link (it starts with npf"+clientID+"://auth) and paste it")

	// ErrBadCode means Nintendo rejected the code in the link.
	ErrBadCode = errkind.New(errkind.Invalid, "nintendo rejected the link: it works once, expires within minutes and only with the sign-in link of this Game Vault since it last started. Reload the page, open the sign-in link again and paste the new one")

	// ErrSignedOut means the stored session can no longer be used.
	ErrSignedOut = source.SignedOut("the Nintendo session is no longer valid (it lasts two years, less if you sign out of all devices): open the sign-in link and paste a new one")

	// ErrKeyChanged means Nintendo's card list no longer takes the key of its own page.
	ErrKeyChanged = errkind.New(errkind.Unavailable, "nintendo changed how its game list is read: Game Vault needs an update")

	errTokenRejected = fmt.Errorf("nintendo rejected the ID token: %w", apiclient.ErrTokenRejected)
)

// cardsQuery is the query of Nintendo's virtual game cards page, with the fields a scan reads.
const cardsQuery = `query getVgcs($idToken: String!, $country: CountryCode!, $language: LanguageCode!, $shopId: Int!, $limit: Int!, $nasLanguage: String!, $offset: Int!, $order: RequestableVgcViewOrder!, $sortBy: RequestableVgcViewSortBy!, $isHidden: Boolean!) @inContext(country: $country, language: $language, shopId: $shopId) {
  account {
    vgc {
      vgcViewsV2(idToken: $idToken, limit: $limit, language: $nasLanguage, offset: $offset, order: $order, sortBy: $sortBy, isHidden: $isHidden) {
        offsetInfo { total }
        views { applicationId applicationName ownerNaId userNaId isLending hasReleasedApplication hasReleasedOunceApplication }
      }
    }
  }
}`

// session is what the source stores between scans.
type session struct {
	SessionToken string `json:"session_token"`
}

// login is the PKCE secret of a sign-in link; it lives in memory until a code uses it.
type login struct {
	verifier string
	url      string
}

// Provider implements sync.Provider and sync.Preparer for Nintendo Accounts.
type Provider struct {
	// Accounts calls the Nintendo Account endpoints; tests point it at a fake server.
	Accounts *apiclient.Client

	// Cards calls the virtual game cards API (its BaseURL is the endpoint itself).
	Cards *apiclient.Client

	// Now is the clock.
	Now func() time.Time

	// log receives what a scan leaves out (WithLogger).
	log *slog.Logger

	// sessions exchanges the pasted links and keeps the sessions' ID tokens.
	sessions *oauthsession.Sessions[session]

	mu    gosync.Mutex
	login login
}

// Option configures a Provider.
type Option func(*Provider)

// WithLogger sends what a scan leaves out to log. Without it nothing is logged.
func WithLogger(log *slog.Logger) Option {
	return func(p *Provider) { p.log = log }
}

// NewProvider returns the Nintendo eShop source with its production endpoints.
func NewProvider(opts ...Option) *Provider {
	p := &Provider{
		Accounts: newClient(defaultAccountsURL, appUserAgent),
		Cards:    newClient(defaultCardsURL, apiclient.BrowserUserAgent),
		Now:      time.Now,
	}
	p.sessions = &oauthsession.Sessions[session]{
		CodeField:  settingLink,
		StateField: settingSession,
		Clean:      cleanLink,
		Exchange:   p.exchange,
		Refresh:    p.refresh,
		// The session token does not rotate: it identifies the session for as long as it lives.
		RefreshToken:     func(s session) string { return s.SessionToken },
		ErrNoCredentials: ErrNoCredentials,
		ErrSignedOut:     ErrSignedOut,
		Now:              func() time.Time { return p.Now() },
	}

	for _, opt := range opts {
		opt(p)
	}

	return p
}

func newClient(baseURL, userAgent string) *apiclient.Client {
	c := apiclient.New(baseURL)
	c.HTTP.Timeout = 30 * time.Second
	c.UserAgent = userAgent

	return c
}

// LinkedStore is the store this package links games to: the source sets the link on every copy it
// imports.
var LinkedStore = game.Store{
	Key:  game.LinkNintendo,
	Name: "Nintendo eShop",
}

// LinkStore implements sync.StoreLinker.
func (p *Provider) LinkStore() game.Store { return LinkedStore }

// Descriptor implements sync.Provider. The sign-in link carries this process's PKCE challenge, so a
// code only works with the link of the running server. It has no sign-in recipe: the extension cannot
// read a link the browser does not open.
func (p *Provider) Descriptor() source.TypeDescriptor {
	return source.TypeDescriptor{
		Type:           Type,
		Name:           "Nintendo eShop",
		DescriptionKey: "sources.nintendo.description",
		Fields: []schema.Field{
			{
				Key:      settingLink,
				LabelKey: "sources.nintendo.link",
				HelpKey:  "sources.nintendo.linkHelp",
				HelpURL:  p.currentLogin().url,
				Kind:     schema.FieldSecret,
			},
			{
				Key:  settingSession,
				Kind: schema.FieldState,
			},
		},
	}
}

// ---- Sign-in ----

// currentLogin returns the sign-in link and its secret, creating them if needed.
func (p *Provider) currentLogin() login {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.login.url == "" {
		p.login = newLogin()
	}

	return p.login
}

func newLogin() login {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // never fails on supported platforms

	verifier := base64.RawURLEncoding.EncodeToString(secret)
	challenge := sha256.Sum256([]byte(verifier))

	q := url.Values{
		"client_id":                           {clientID},
		"redirect_uri":                        {redirectURI},
		"response_type":                       {"session_token_code"},
		"scope":                               {scope},
		"session_token_code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"session_token_code_challenge_method": {"S256"},
		"state":                               {rand.Text()},
		"theme":                               {"login_form"},
	}

	return login{
		verifier: verifier,
		url:      defaultAccountsURL + "/authorize?" + q.Encode(),
	}
}

// cleanLink returns the code in the button's link (npf…://auth#session_token_code=…&state=…).
func cleanLink(pasted string) (string, error) {
	link := strings.Trim(strings.TrimSpace(pasted), `"'`)
	if link == "" || link == schema.SecretPlaceholder {
		return link, nil
	}

	rest, ok := strings.CutPrefix(link, redirectURI)
	if !ok {
		return "", ErrNotTheLink
	}

	q, err := url.ParseQuery(strings.TrimLeft(rest, "/#?"))
	if err != nil || q.Get("session_token_code") == "" {
		return "", ErrNotTheLink
	}

	return q.Get("session_token_code"), nil
}

// post calls an account endpoint. A refusal (400 invalid_grant, 401, 403) is reported as rejected; a
// 429 or an outage is a passing trouble, never "sign in again".
func (p *Provider) post(ctx context.Context, r apiclient.Request, out any) (rejected bool, err error) {
	r.Method = http.MethodPost

	res, err := p.Accounts.Send(ctx, r)
	if err != nil {
		return false, fmt.Errorf("nintendo sign-in: %w", apiclient.ClassifyError(ctx, err))
	}

	switch {
	case apiclient.Rejected(res.Status):
		return true, nil
	case !res.OK():
		return false, fmt.Errorf("nintendo sign-in: %w", apiclient.ClassifyStatus(res.Status))
	}

	if err := res.Decode(out); err != nil {
		return false, errors.New("nintendo sign-in: unexpected answer")
	}

	return false, nil
}

// exchange trades the code of a link for a session (oauthsession.Sessions.Exchange).
func (p *Provider) exchange(ctx context.Context, code string) (oauthsession.Grant[session], error) {
	var out struct {
		SessionToken string `json:"session_token"`
	}

	rejected, err := p.post(ctx, apiclient.Request{
		Path: "/api/session_token",
		Form: url.Values{
			"client_id":                   {clientID},
			"session_token_code":          {code},
			"session_token_code_verifier": {p.currentLogin().verifier},
		},
	}, &out)
	if err != nil {
		return oauthsession.Grant[session]{}, err
	}

	if rejected || out.SessionToken == "" {
		return oauthsession.Grant[session]{}, ErrBadCode
	}

	// The secret is used up: the next sign-in link gets a new one.
	p.mu.Lock()
	p.login = login{}
	p.mu.Unlock()

	s := session{SessionToken: out.SessionToken}

	g, err := p.refresh(ctx, s)
	if err != nil && !errors.Is(err, source.ErrSignedOut) {
		// The link is spent, but the session is good: keep it, with an ID token already due for renewal.
		return oauthsession.Grant[session]{
			Session:     s,
			AccessToken: "none yet", // never sent: it is over before it is first used
			Lifetime:    time.Nanosecond,
		}, nil
	}

	return g, err
}

// refresh gets a new ID token for the session (oauthsession.Sessions.Refresh). The session token does
// not rotate, so the session stays the same.
func (p *Provider) refresh(ctx context.Context, s session) (oauthsession.Grant[session], error) {
	var out struct {
		IDToken   string `json:"id_token"`
		ExpiresIn int    `json:"expires_in"`
	}

	rejected, err := p.post(ctx, apiclient.Request{
		Path: "/api/token",
		Body: map[string]string{
			"client_id":     clientID,
			"session_token": s.SessionToken,
			"grant_type":    grantType,
		},
	}, &out)

	switch {
	case err != nil:
		return oauthsession.Grant[session]{}, err
	case rejected:
		return oauthsession.Grant[session]{}, ErrSignedOut
	case out.IDToken == "":
		return oauthsession.Grant[session]{}, errors.New("nintendo sign-in: no ID token in the answer")
	}

	return oauthsession.Grant[session]{
		Session:     s,
		AccessToken: out.IDToken, // what the card list asks for, instead of the access token
		Lifetime:    time.Duration(cmp.Or(out.ExpiresIn, 900)) * time.Second,
	}, nil
}

// Prepare implements sync.Preparer: a pasted link is exchanged for a session, which is stored instead
// of the link (it works once).
func (p *Provider) Prepare(ctx context.Context, settings schema.Settings) (schema.Settings, error) {
	return p.sessions.Prepare(ctx, settings)
}

// claims are what a scan reads in the ID token.
type claims struct {
	// Country is the account's, which the card list asks for.
	Country string `json:"country"`

	// AccountID is the account's id, as in a card's OwnerID.
	AccountID string `json:"sub"`
}

// claimsOf reads an ID token. Nintendo checks the token; here it is only read.
func claimsOf(idToken string) (claims, error) {
	var c claims

	if parts := strings.Split(idToken, "."); len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "=")); err == nil {
			_ = json.Unmarshal(raw, &c) // no country is reported below
		}
	}

	if c.Country == "" {
		return c, errors.New("nintendo sign-in: the ID token does not say the account's country")
	}

	return c, nil
}

// ---- Library ----

// card is a virtual game card. It may hold a game, add-on content or both.
type card struct {
	ID      string `json:"applicationId"`
	Name    string `json:"applicationName"`
	OwnerID string `json:"ownerNaId"`
	UserID  string `json:"userNaId"`
	Lending bool   `json:"isLending"`
	HasGame bool   `json:"hasReleasedApplication"`
	Switch2 bool   `json:"hasReleasedOunceApplication"`
}

// page reads one page of the visible or the hidden cards, and how many there are in all.
func (p *Provider) page(ctx context.Context, idToken, country string, hidden bool, offset int) ([]card, int, error) {
	res, err := p.Cards.Send(ctx, apiclient.Request{
		Method: http.MethodPost,
		Header: http.Header{"X-Nintendo-Savanna-Client-Id": {portalKey}},
		Body: apiclient.GraphQLBody{
			Query: cardsQuery,
			Variables: map[string]any{
				"idToken":     idToken,
				"country":     country,
				"language":    language,
				"nasLanguage": nasLanguage,
				"shopId":      shopID,
				"limit":       pageSize,
				"offset":      offset,
				"order":       "ASC",
				"sortBy":      "ACTIVATED_DATE",
				"isHidden":    hidden,
			},
		},
	})
	if err != nil {
		return nil, 0, fmt.Errorf("nintendo library: %w", apiclient.ClassifyError(ctx, err))
	}

	if apiclient.Transient(res.Status) {
		return nil, 0, fmt.Errorf("nintendo library: %w", apiclient.ClassifyStatus(res.Status))
	}

	// Every error's message is just "error": what happened is in the extensions, by Nintendo's own
	// names, so the shared GraphQL reader would not tell them apart.
	var out struct {
		Errors []struct {
			Extensions struct {
				Title  string `json:"title"`
				Code   string `json:"errorCode"`
				Module string `json:"module"`
			} `json:"extensions"`
		} `json:"errors"`
		Data struct {
			Account struct {
				VGC struct {
					Views *struct {
						OffsetInfo struct {
							Total int `json:"total"`
						} `json:"offsetInfo"`
						Views []card `json:"views"`
					} `json:"vgcViewsV2"`
				} `json:"vgc"`
			} `json:"account"`
		} `json:"data"`
	}

	decodeErr := res.Decode(&out)

	if len(out.Errors) > 0 {
		e := out.Errors[0].Extensions

		switch {
		case e.Code == "5202":
			return nil, 0, ErrKeyChanged
		case e.Module == "NAS", strings.HasPrefix(e.Title, "JWT_"), strings.Contains(e.Title, "TOKEN"):
			return nil, 0, errTokenRejected // the Nintendo Account System did not take the ID token
		}

		return nil, 0, fmt.Errorf("nintendo library: error %s %s", e.Code, e.Title)
	}

	views := out.Data.Account.VGC.Views

	switch {
	case res.Status == http.StatusUnauthorized:
		return nil, 0, errTokenRejected
	case !res.OK():
		return nil, 0, fmt.Errorf("nintendo library: %w", apiclient.ClassifyStatus(res.Status))
	case decodeErr != nil, views == nil:
		return nil, 0, errors.New("nintendo library: no games in the answer")
	}

	return views.Views, views.OffsetInfo.Total, nil
}

// cards reads every card, the hidden ones too: hiding a game must not look like losing it.
func (p *Provider) cards(ctx context.Context, idToken, country string) ([]card, error) {
	var all []card

	for _, hidden := range []bool{false, true} {
		read := 0

		for n := 0; ; n++ {
			if n == maxPages {
				return nil, errors.New("nintendo library: the list of games does not end")
			}

			batch, total, err := p.page(ctx, idToken, country, hidden, read)
			if err != nil {
				return nil, err
			}

			all = append(all, batch...)
			read += len(batch)

			if len(batch) == 0 || read >= total {
				break
			}
		}
	}

	return all, nil
}

// mapCards turns cards into copies, one per game: a card for both consoles, or upgraded to Switch 2
// later, stays one copy. Borrowed games and cards with only add-on content (whose game is usually a
// cartridge) are counted in skips.
func mapCards(cards []card, accountID string, skips *source.Skipped) []game.ImportedCopy {
	var out []game.ImportedCopy

	seen := map[string]bool{}

	for _, c := range cards {
		name := strings.TrimSpace(c.Name)
		if c.ID == "" || name == "" || seen[c.ID] {
			continue
		}

		// The account's own games stay its own while they are out on loan.
		lent := c.Lending || (c.OwnerID != "" && c.UserID != "" && c.OwnerID != c.UserID)
		if own := c.OwnerID != "" && c.OwnerID == accountID; lent && !own {
			skips.Add("games borrowed from the family group")
			continue
		}

		if !c.HasGame && !c.Switch2 {
			skips.Add("DLC and add-ons without their game")
			continue
		}

		seen[c.ID] = true

		// The console is the platform and the system, as the PlayStation source does.
		system := game.SystemSwitch
		if c.Switch2 {
			system = game.SystemSwitch2
		}

		out = append(out, game.ImportedCopy{
			ExternalID: "nintendo:" + c.ID,
			Links:      game.Links{LinkedStore.Key: c.ID},
			Title:      name,
			System:     system,
			Details: game.CopyDetails{
				Kind:     game.KindLibrary,
				Platform: system,
				Status:   game.StatusOwned,
				Origin:   game.PlatformNintendo,
			},
		})
	}

	slices.SortFunc(out, func(a, b game.ImportedCopy) int { return strings.Compare(a.Title, b.Title) })

	return out
}

// Test implements sync.Provider: it signs in and reads the first page of games.
func (p *Provider) Test(ctx context.Context, settings schema.Settings) error {
	return p.sessions.WithRetry(ctx, settings, func(idToken string) error {
		c, err := claimsOf(idToken)
		if err != nil {
			return err
		}

		_, _, err = p.page(ctx, idToken, c.Country, false, 0)

		return err
	})
}

// Fetch implements sync.Provider.
func (p *Provider) Fetch(ctx context.Context, settings schema.Settings) ([]game.ImportedCopy, []string, error) {
	var (
		cards     []card
		accountID string
	)

	err := p.sessions.WithRetry(ctx, settings, func(idToken string) error {
		c, err := claimsOf(idToken)
		if err != nil {
			return err
		}

		accountID = c.AccountID
		cards, err = p.cards(ctx, idToken, c.Country)

		return err
	})
	if err != nil {
		return nil, nil, err
	}

	skips := source.Skipped{Store: "Nintendo"}
	copies := mapCards(cards, accountID, &skips)
	skips.Log(p.log)

	var warnings []string
	if len(copies) == 0 {
		warnings = append(warnings, "Nintendo returned no digital Switch or Switch 2 games for this account (cartridges, and games for older consoles, are not in its list)")
	}

	return copies, warnings, nil
}
