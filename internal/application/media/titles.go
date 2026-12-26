package media

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gamevault/internal/application/providers"
	"gamevault/internal/domain/game"
	"gamevault/internal/domain/provider"
	"gamevault/internal/domain/schema"
)

const (
	// titleSearchTimeout is the longest a title search waits for a provider: somebody is typing, so
	// the answers there are by then are worth more than a complete list later.
	titleSearchTimeout = 6 * time.Second

	// maxTitleQuery is the longest text searched, in characters; no title is longer.
	maxTitleQuery = 120

	// maxTitleMatches is the most games a title search returns.
	maxTitleMatches = 12
)

// TitleMatch is a game a provider found by a part of its title.
type TitleMatch struct {
	Title string

	// Year is the year of the first release; 0 when unknown.
	Year int

	// Systems are the systems the game came out on, as the catalog names them; none when unknown.
	Systems []string

	// ThumbURL is a small image of the game, on a host its provider declares (ImageHoster).
	ThumbURL string

	// Links are the game's store links, known without doubt.
	Links    game.Links
	Provider provider.ID
}

// TitleSearcher is an optional port for cover and metadata providers that can find games while the
// user is still typing the title.
type TitleSearcher interface {
	providers.Impl

	// SearchTitles returns the games whose title has the words of query, the last one maybe cut
	// short, best first. No match is not an error.
	SearchTitles(ctx context.Context, query string, settings schema.Settings) ([]TitleMatch, error)
}

// Titles proposes games while the user types a title.
type Titles struct {
	reg *providers.Registry
	log *slog.Logger
}

// NewTitles builds the title search over the providers in reg. Options: WithLogger.
func NewTitles(reg *providers.Registry, opts ...TitlesOption) *Titles {
	t := &Titles{
		reg: reg,
		log: slog.New(slog.DiscardHandler),
	}
	for _, o := range opts {
		o.applyTitles(t)
	}

	return t
}

// Search asks every enabled provider at once for games titled like query and returns them as one
// list, closest titles first. A provider that fails or is slow is left out: the title can always be
// typed whole.
func (t *Titles) Search(ctx context.Context, query string) ([]TitleMatch, error) {
	query = strings.Join(strings.Fields(query), " ")
	if n := utf8.RuneCountInString(query); n < minSearchLen || n > maxTitleQuery {
		return nil, nil
	}

	searchers, err := t.searchers(ctx)
	if err != nil {
		return nil, err
	}

	sctx, cancel := context.WithTimeout(ctx, titleSearchTimeout)
	defer cancel()

	found := make([][]TitleMatch, len(searchers))

	var wg sync.WaitGroup
	for i, s := range searchers {
		wg.Go(func() { found[i] = t.ask(sctx, s, query) })
	}

	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("title search: %w", err)
	}

	return mergeTitles(query, found), nil
}

// titleSearch is an enabled provider that searches titles, with its settings.
type titleSearch struct {
	impl     TitleSearcher
	settings schema.Settings
}

// searchers returns the enabled providers that search titles. Those sharing their settings (a
// service's covers and sheets) search the same catalog, so only the first is kept.
func (t *Titles) searchers(ctx context.Context) ([]titleSearch, error) {
	var (
		out    []titleSearch
		groups []string
	)

	for _, kind := range []provider.Kind{provider.KindCover, provider.KindMetadata} {
		impls := implsOf[TitleSearcher](t.reg, kind)

		views, err := t.reg.Enabled(ctx, kind)
		if err != nil {
			return nil, err
		}

		for _, v := range withImpl(views, impls) {
			if g := v.Descriptor.SettingsGroup; g != "" {
				if slices.Contains(groups, g) {
					continue
				}

				groups = append(groups, g)
			}

			out = append(out, titleSearch{
				impl:     impls[v.ID()],
				settings: v.Settings(),
			})
		}
	}

	return out, nil
}

// ask runs one provider's search. A search given up (the user typed on, or it took too long) says
// nothing about the provider, so it does not count for its status.
func (t *Titles) ask(ctx context.Context, s titleSearch, query string) []TitleMatch {
	id := s.impl.Descriptor().ID

	matches, err := s.impl.SearchTitles(ctx, query, s.settings)
	if ctx.Err() != nil {
		return nil
	}

	t.reg.ReportResult(id, err)

	if err != nil {
		t.log.Debug("title search", "provider", id, "error", err)
		return nil
	}

	for i := range matches {
		matches[i].Provider = id
	}

	return matches
}

// reExtra matches the titles of what stores sell next to a game, which nobody collects as one.
var reExtra = regexp.MustCompile(`(?i)\b(soundtrack|ost|demo|playtest)\W*$`)

// mergeTitles joins the providers' matches into one list, the closest titles to query first, the
// shorter ones among those. The same title with the same year is one game; with different years they are two (an original and its
// remake). A match without a year joins the only game with its title. Joined matches lose
// their links, which may be another year's: the automatic links find them with more care.
func mergeTitles(query string, found [][]TitleMatch) []TitleMatch {
	var dated, undated []TitleMatch

	for i := range slices.MaxFunc(append(found, nil), byLen) {
		for _, matches := range found {
			switch {
			case i >= len(matches) || strings.TrimSpace(matches[i].Title) == "" || reExtra.MatchString(matches[i].Title):
			case matches[i].Year != 0:
				dated = append(dated, matches[i])
			default:
				undated = append(undated, matches[i])
			}
		}
	}

	var out []TitleMatch

	for _, m := range append(dated, undated...) {
		var same []int

		for i, o := range out {
			if game.SameTitle(o.Title, m.Title) && (m.Year == 0 || o.Year == m.Year) {
				same = append(same, i)
			}
		}

		if len(same) == 1 {
			joinTitle(&out[same[0]], m)
			continue
		}

		out = append(out, m)
	}

	slices.SortStableFunc(out, func(a, b TitleMatch) int {
		return cmp.Or(
			cmp.Compare(titleDistance(query, a.Title), titleDistance(query, b.Title)),
			cmp.Compare(utf8.RuneCountInString(a.Title), utf8.RuneCountInString(b.Title)),
		)
	})

	return out[:min(len(out), maxTitleMatches)]
}

func byLen(a, b []TitleMatch) int { return cmp.Compare(len(a), len(b)) }

// joinTitle completes into with what m knows of the same game.
func joinTitle(into *TitleMatch, m TitleMatch) {
	if into.ThumbURL == "" {
		into.ThumbURL = m.ThumbURL
	}

	for _, s := range m.Systems {
		if !slices.Contains(into.Systems, s) {
			into.Systems = append(into.Systems, s)
		}
	}

	into.Links = nil
}

// titleDistance ranks a title for what was typed: the title itself, one that starts with it, one
// that has it inside, any other.
func titleDistance(query, title string) int {
	q, t := strings.ToLower(query), strings.ToLower(title)

	switch {
	case game.SameTitle(query, title):
		return 0
	case strings.HasPrefix(t, q):
		return 1
	case strings.Contains(t, q):
		return 2
	default:
		return 3
	}
}
