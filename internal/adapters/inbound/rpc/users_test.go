package rpc_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "gamevault/internal/gen/gamevault/v1"
	"gamevault/internal/gen/gamevault/v1/gamevaultv1connect"
)

// signIn signs a person in with the fake provider on a browser of their own.
func signIn(t *testing.T, idp *fakeIdP, base, subject string, groups ...string) ssoBrowser {
	t.Helper()

	idp.claims = map[string]any{
		"sub":                subject,
		"preferred_username": "alex@example.com", // the same for everyone: names must not clash
		"groups":             groups,
	}
	b := newSSOBrowser(t, base)
	require.Equal(t, "/", b.finish(b.start(idp)))

	return b
}

func (b ssoBrowser) importGame(ctx context.Context, title string) {
	b.t.Helper()

	_, err := gamevaultv1connect.NewSystemServiceClient(b.Client, b.base).ImportCsv(ctx, connect.NewRequest(&pb.ImportCsvRequest{
		Content: []byte("title,platform,kind\n" + title + ",PS4,physical\n"),
	}))
	require.NoError(b.t, err)
}

func (b ssoBrowser) games(ctx context.Context) []*pb.Game {
	b.t.Helper()

	res, err := gamevaultv1connect.NewGameServiceClient(b.Client, b.base).ListGames(ctx, connect.NewRequest(&pb.ListGamesRequest{}))
	require.NoError(b.t, err)

	return res.Msg.Games
}

func TestUsers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	idp := newFakeIdP(t)
	cfg := ssoConfig(idp)
	cfg.AdminGroups = []string{"admins"}
	c := newServerWithOIDC(t, cfg, &fakeProvider{})

	// The standard user comes first: that must not make them the owner.
	user := signIn(t, idp, c.baseURL, "user", "games")
	admin := signIn(t, idp, c.baseURL, "admin", "admins")

	t.Run("each user has a name and a role", func(t *testing.T) {
		u, a := user.status(ctx).Principal, admin.status(ctx).Principal
		assert.Equal(t, "alex", u.Name)
		assert.False(t, u.Admin)
		assert.Equal(t, "alex-2", a.Name)
		assert.True(t, a.Admin)
	})

	user.importGame(ctx, "Users Game")
	admin.importGame(ctx, "Admins Game")

	t.Run("each user sees only their games, also after signing in again", func(t *testing.T) {
		for _, b := range []ssoBrowser{user, signIn(t, idp, c.baseURL, "user", "games")} {
			games := b.games(ctx)
			require.Len(t, games, 1)
			assert.Equal(t, "Users Game", games[0].Title)
		}

		games := admin.games(ctx)
		require.Len(t, games, 1)
		assert.Equal(t, "Admins Game", games[0].Title)
	})

	t.Run("a game's id is of no use to another user", func(t *testing.T) {
		_, err := gamevaultv1connect.NewGameServiceClient(user.Client, c.baseURL).GetGame(ctx, connect.NewRequest(&pb.GetGameRequest{
			Id: admin.games(ctx)[0].Id,
		}))
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	})

	t.Run("a trusted network no longer replaces signing in", func(t *testing.T) {
		_, err := c.games.ListGames(ctx, connect.NewRequest(&pb.ListGamesRequest{}))
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	})

	t.Run("only the owner can have a password besides single sign-on", func(t *testing.T) {
		set := func(b ssoBrowser) error {
			_, err := gamevaultv1connect.NewAuthServiceClient(b.Client, c.baseURL).ChangePassword(ctx, connect.NewRequest(&pb.ChangePasswordRequest{
				NewPassword: "correct horse",
			}))

			return err
		}

		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(set(user)))
		require.NoError(t, set(admin))

		admin = signIn(t, idp, c.baseURL, "admin", "admins") // a new password closes the sessions
	})

	t.Run("a standard user is not told the server's folders", func(t *testing.T) {
		for _, b := range []ssoBrowser{user, admin} {
			res, err := gamevaultv1connect.NewSystemServiceClient(b.Client, c.baseURL).GetStatus(ctx, connect.NewRequest(&pb.GetStatusRequest{}))
			require.NoError(t, err)
			assert.Equal(t, b == admin, res.Msg.ConfigDir != "")
		}
	})

	t.Run("the server's settings and logs are for administrators", func(t *testing.T) {
		userAuth := gamevaultv1connect.NewAuthServiceClient(user.Client, c.baseURL)

		settings, err := userAuth.GetAuthSettings(ctx, connect.NewRequest(&pb.GetAuthSettingsRequest{}))
		require.NoError(t, err)
		assert.Nil(t, settings.Msg.Settings)
		assert.Empty(t, settings.Msg.ClientAddress)
		assert.Equal(t, "alex", settings.Msg.Username)

		_, err = userAuth.UpdateAuthSettings(ctx, connect.NewRequest(&pb.UpdateAuthSettingsRequest{Settings: &pb.AuthSettings{}}))
		assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))

		_, err = gamevaultv1connect.NewLogServiceClient(user.Client, c.baseURL).ListLogFiles(ctx, connect.NewRequest(&pb.ListLogFilesRequest{}))
		assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))

		_, err = gamevaultv1connect.NewLogServiceClient(admin.Client, c.baseURL).ListLogFiles(ctx, connect.NewRequest(&pb.ListLogFilesRequest{}))
		assert.NoError(t, err)
	})

	t.Run("an access token looks up its user's games and no one else's", func(t *testing.T) {
		userAuth := gamevaultv1connect.NewAuthServiceClient(user.Client, c.baseURL)
		adminAuth := gamevaultv1connect.NewAuthServiceClient(admin.Client, c.baseURL)

		token, err := userAuth.CreateAccessToken(ctx, connect.NewRequest(&pb.CreateAccessTokenRequest{Name: "Laptop"}))
		require.NoError(t, err)

		list, err := adminAuth.ListAccessTokens(ctx, connect.NewRequest(&pb.ListAccessTokensRequest{}))
		require.NoError(t, err)
		assert.Empty(t, list.Msg.Tokens)

		_, err = adminAuth.RevokeAccessToken(ctx, connect.NewRequest(&pb.RevokeAccessTokenRequest{Id: token.Msg.Token.Id}))
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))

		own := func(title string) string {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+gamevaultv1connect.OwnershipServiceCheckOwnershipProcedure,
				bytes.NewBufferString(`{"items":[{"title":"`+title+`"}]}`))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token.Msg.Secret)

			res, err := http.DefaultClient.Do(req)
			require.NoError(t, err)

			defer res.Body.Close()

			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, res.StatusCode, string(body))

			return string(body)
		}

		assert.Contains(t, own("Users Game"), "Users Game")
		assert.NotContains(t, own("Admins Game"), "PS4")
	})

	t.Run("losing the administrators' group takes the role away at the next sign-in", func(t *testing.T) {
		demoted := signIn(t, idp, c.baseURL, "admin", "games")

		assert.False(t, demoted.status(ctx).Principal.Admin)
		assert.False(t, admin.status(ctx).Principal.Admin, "a session already open loses it too")
		assert.Equal(t, "Admins Game", demoted.games(ctx)[0].Title, "the catalog stays theirs")
	})
}

func TestUsers_existingOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	for name, tc := range map[string]struct {
		adminGroups []string
		takesOver   bool
	}{
		"an administrator takes over the owner's catalog": {[]string{"admins"}, true},
		"nobody does when no administrator is configured": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIdP(t)
			cfg := ssoConfig(idp)
			cfg.AdminGroups = tc.adminGroups
			c := newServerWithOIDC(t, cfg, &fakeProvider{})

			_, err := gamevaultv1connect.NewAuthServiceClient(http.DefaultClient, c.baseURL).Setup(ctx, connect.NewRequest(&pb.SetupRequest{
				Username: "owner",
				Password: "correct horse",
			}))
			require.NoError(t, err)

			_, err = c.system.ImportCsv(ctx, connect.NewRequest(&pb.ImportCsvRequest{Content: []byte("title,platform,kind\nOld Game,PS4,physical\n")}))
			require.NoError(t, err)

			assert.Empty(t, signIn(t, idp, c.baseURL, "user", "games").games(ctx))

			b := signIn(t, idp, c.baseURL, "admin", "games", "admins")
			assert.Equal(t, tc.takesOver, b.status(ctx).Principal.Name == "owner")
			assert.Equal(t, tc.takesOver, len(b.games(ctx)) == 1)
		})
	}
}
