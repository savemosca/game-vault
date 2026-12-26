package nintendo

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gamevault/internal/domain/game"
	"gamevault/internal/domain/schema"
	"gamevault/internal/domain/source"
)

// fakeNintendo mimics the account endpoints (one code, checked against the sign-in link's challenge)
// and the card list.
type fakeNintendo struct {
	challenge string
	visible   []string // cards, as JSON
	hidden    []string
	pageLimit int // how many cards a page gives, whatever is asked

	codeUsed    bool
	signedOut   bool
	down        bool   // every endpoint answers 503
	tokenDown   bool   // only the ID token's does
	cardsError  string // the "extensions" of the card list's error
	rejectFirst bool   // the first ID token is refused before its time
	issued      int
}

func idToken(n int) string {
	return "h." + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"country":"GB","sub":"me","n":%d}`, n)) + ".s"
}

func (f *fakeNintendo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	refuse := func() { http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest) }

	if f.down || f.tokenDown && r.URL.Path == "/api/token" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	switch r.URL.Path {
	case "/api/session_token":
		sum := sha256.Sum256([]byte(r.FormValue("session_token_code_verifier")))
		if f.codeUsed || r.FormValue("session_token_code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			refuse()
			return
		}

		f.codeUsed = true

		fmt.Fprint(w, `{"code":"x","session_token":"session-1"}`)
	case "/api/token":
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["session_token"] != "session-1" || f.signedOut {
			refuse()
			return
		}

		f.issued++
		fmt.Fprintf(w, `{"id_token":%q,"access_token":"not-this-one","expires_in":900}`, idToken(f.issued))
	case "/graphql":
		f.cards(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeNintendo) cards(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Variables struct {
			IDToken string `json:"idToken"`
			Country string `json:"country"`
			Offset  int    `json:"offset"`
			Hidden  bool   `json:"isHidden"`
		} `json:"variables"`
	}

	_ = json.NewDecoder(r.Body).Decode(&body)
	v := body.Variables

	fail := func(extensions string) {
		fmt.Fprintf(w, `{"errors":[{"message":"error","extensions":%s}],"data":{"account":{"vgc":{"vgcViewsV2":null}}}}`, extensions)
	}

	switch {
	case r.Header.Get("X-Nintendo-Savanna-Client-Id") != portalKey:
		fail(`{"errorCode":"5202","title":"UNAUTHORIZED"}`)
		return
	case f.cardsError != "":
		fail(f.cardsError)
		return
	case v.IDToken != idToken(f.issued), v.Country != "GB", f.rejectFirst && f.issued == 1:
		fail(`{"errorCode":"9711","title":"JWT_VERIFY_FAILED","module":"NAS"}`)
		return
	}

	all := f.visible
	if v.Hidden {
		all = f.hidden
	}

	page := all[min(v.Offset, len(all)):min(v.Offset+f.pageLimit, len(all))]
	views := make([]json.RawMessage, 0, len(page))

	for _, c := range page {
		views = append(views, json.RawMessage(c))
	}

	raw, _ := json.Marshal(views)
	fmt.Fprintf(w, `{"data":{"account":{"vgc":{"vgcViewsV2":{"offsetInfo":{"total":%d},"views":%s}}}}}`, len(all), raw)
}

// newFake returns a provider that talks to a fake Nintendo, which knows the provider's sign-in link.
func newFake(t *testing.T) (*Provider, *fakeNintendo) {
	t.Helper()

	f := &fakeNintendo{pageLimit: pageSize}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	p := NewProvider()
	p.Accounts.BaseURL, p.Cards.BaseURL = srv.URL, srv.URL+"/graphql"

	link, err := url.Parse(p.Descriptor().Fields[0].HelpURL)
	require.NoError(t, err)

	f.challenge = link.Query().Get("session_token_code_challenge")

	return p, f
}

const goodLink = redirectURI + "#session_state=abc&session_token_code=good-code&state=xyz"

func signedIn() schema.Settings {
	return schema.Settings{settingSession: `{"session_token":"session-1"}`}
}

func TestProvider_signIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("GIVEN the link of the sign-in page's button", func(t *testing.T) {
		p, _ := newFake(t)
		before := p.Descriptor().Fields[0].HelpURL

		out, err := p.Prepare(ctx, schema.Settings{settingLink: " " + goodLink + "\n"})
		require.NoError(t, err)

		t.Run("THEN the session is stored instead of the link, and works", func(t *testing.T) {
			assert.JSONEq(t, `{"session_token":"session-1"}`, out[settingSession])
			assert.NotContains(t, out, settingLink)
			assert.NoError(t, p.Test(ctx, out))
		})

		t.Run("AND the next sign-in gets another link", func(t *testing.T) {
			assert.NotEqual(t, before, p.Descriptor().Fields[0].HelpURL)
		})
	})

	for name, tc := range map[string]struct {
		pasted string
		want   error
	}{
		"nothing":                       {"", ErrNoCredentials},
		"the address of the page":       {"https://accounts.nintendo.com/connect/1.0.0/authorize?client_id=x", ErrNotTheLink},
		"a link without a code":         {redirectURI + "#error=access_denied", ErrNotTheLink},
		"a code used, expired or wrong": {redirectURI + "#session_token_code=old-code", ErrBadCode},
	} {
		t.Run("GIVEN "+name+" THEN it says what to do", func(t *testing.T) {
			p, _ := newFake(t)

			_, err := p.Prepare(ctx, schema.Settings{settingLink: tc.pasted})
			assert.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("GIVEN trouble right after the link is spent THEN the session is kept and used later", func(t *testing.T) {
		p, f := newFake(t)
		f.tokenDown = true

		out, err := p.Prepare(ctx, schema.Settings{settingLink: goodLink})
		require.NoError(t, err)

		f.tokenDown = false

		assert.NoError(t, p.Test(ctx, out))
	})

	t.Run("GIVEN Nintendo is down THEN the link is not blamed", func(t *testing.T) {
		p, f := newFake(t)
		f.down = true

		_, err := p.Prepare(ctx, schema.Settings{settingLink: goodLink})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrBadCode)
	})
}

func TestProvider_fetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("GIVEN cards of every kind, over several pages", func(t *testing.T) {
		p, f := newFake(t)
		f.pageLimit = 2
		f.visible = []string{
			`{"applicationId":"0100A","applicationName":"Zebra Racing","ownerNaId":"me","userNaId":"me","hasReleasedApplication":true}`,
			`{"applicationId":"0400B","applicationName":"Apple Quest","ownerNaId":"me","userNaId":"me","hasReleasedApplication":true,"hasReleasedOunceApplication":true}`,
			`{"applicationId":"0100C","applicationName":"Cartridge Game","hasReleasedApplication":false}`,
			`{"applicationId":"0100D","applicationName":"Borrowed Game","ownerNaId":"family","userNaId":"me","hasReleasedApplication":true}`,
			`{"applicationId":"0100E","applicationName":"Unknown Loan","isLending":true,"hasReleasedApplication":true}`,
			`{"applicationId":"0100G","applicationName":"Lent Game","ownerNaId":"me","userNaId":"family","isLending":true,"hasReleasedApplication":true}`,
			`{"applicationId":"0400H","applicationName":"New Game","hasReleasedOunceApplication":true}`,
		}
		f.hidden = []string{`{"applicationId":"0100F","applicationName":"Hidden Game","hasReleasedApplication":true}`}

		copies, warnings, err := p.Fetch(ctx, signedIn())
		require.NoError(t, err)
		assert.Empty(t, warnings)

		t.Run("THEN the account's games are imported, hidden ones too, each on its console", func(t *testing.T) {
			got := map[string]string{}
			for _, c := range copies {
				got[c.Title] = c.System
			}

			assert.Equal(t, map[string]string{
				"Apple Quest":  game.SystemSwitch2,
				"Hidden Game":  game.SystemSwitch,
				"Lent Game":    game.SystemSwitch,
				"New Game":     game.SystemSwitch2,
				"Zebra Racing": game.SystemSwitch,
			}, got)
		})

		t.Run("AND a copy has a stable id, its store link and its origin", func(t *testing.T) {
			assert.Equal(t, game.ImportedCopy{
				ExternalID: "nintendo:0400B",
				Links:      game.Links{"nintendo": "0400B"},
				Title:      "Apple Quest",
				System:     game.SystemSwitch2,
				Details: game.CopyDetails{
					Kind:     game.KindLibrary,
					Platform: game.SystemSwitch2,
					Status:   game.StatusOwned,
					Origin:   game.PlatformNintendo,
				},
			}, copies[0])
		})
	})

	t.Run("GIVEN an account without digital games THEN a warning says so", func(t *testing.T) {
		p, _ := newFake(t)

		copies, warnings, err := p.Fetch(ctx, signedIn())
		require.NoError(t, err)
		assert.Empty(t, copies)
		assert.Len(t, warnings, 1)
	})

	t.Run("GIVEN an ID token refused before its time THEN it is renewed once", func(t *testing.T) {
		p, f := newFake(t)
		f.rejectFirst = true

		require.NoError(t, p.Test(ctx, signedIn()))
		assert.Equal(t, 2, f.issued)
	})

	t.Run("GIVEN a session Nintendo ended THEN the user must sign in again", func(t *testing.T) {
		p, f := newFake(t)
		f.signedOut = true

		assert.ErrorIs(t, p.Test(ctx, signedIn()), source.ErrSignedOut)
	})

	t.Run("GIVEN an outage THEN nobody is signed out", func(t *testing.T) {
		p, f := newFake(t)
		f.down = true

		err := p.Test(ctx, signedIn())
		require.Error(t, err)
		assert.NotErrorIs(t, err, source.ErrSignedOut)
	})

	t.Run("GIVEN the page's key changed THEN an update is asked for, not a sign-in", func(t *testing.T) {
		p, f := newFake(t)
		f.cardsError = `{"errorCode":"5202","title":"UNAUTHORIZED"}`

		err := p.Test(ctx, signedIn())
		require.ErrorIs(t, err, ErrKeyChanged)
		assert.NotErrorIs(t, err, source.ErrSignedOut)
	})
}
