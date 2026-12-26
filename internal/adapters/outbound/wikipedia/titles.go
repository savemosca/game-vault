package wikipedia

import (
	"context"
	"regexp"
	"slices"
	"strconv"

	"gamevault/internal/application/media"
	"gamevault/internal/domain/schema"
)

// titleHits is how many items a title search looks through: a common word names people and places
// before games.
const titleHits = 50

// titleGames is the most games a title search reads the platforms and dates of, in one request.
const titleGames = 25

var (
	// reGame matches the English description of a video game ("2015 action role-playing video game").
	reGame = regexp.MustCompile(`(?i)\bvideo ?games?\b`)

	// reNotGame matches the descriptions of what surrounds games.
	reNotGame = regexp.MustCompile(`(?i)\b(series|franchise|soundtrack|character|descriptor|company|developer of|publisher|magazine|genre)\b`)
)

// systemByItem maps a platform's Wikidata item to its Game Vault system (platformItems reversed).
var systemByItem = func() map[string]string {
	out := map[string]string{}

	for system, items := range platformItems {
		for _, it := range items {
			out[it] = system
		}
	}

	return out
}()

// SearchTitles implements media.TitleSearcher with Wikidata, which knows the games of every console
// and needs no key: the items labeled like query and described as a video game, then their
// platforms and dates.
func (d *Details) SearchTitles(ctx context.Context, query string, _ schema.Settings) ([]media.TitleMatch, error) {
	hits, err := d.search(ctx, query, "en", titleHits)
	if err != nil {
		return nil, err
	}

	hits = slices.DeleteFunc(hits, func(h searchHit) bool {
		return h.Label == "" || !reGame.MatchString(h.Description) || reNotGame.MatchString(h.Description)
	})
	hits = hits[:min(len(hits), titleGames)]

	ids := make([]string, 0, len(hits))
	for _, h := range hits {
		ids = append(ids, h.ID)
	}

	items, err := d.entities(ctx, ids, "claims", "en")
	if err != nil {
		return nil, err
	}

	out := make([]media.TitleMatch, 0, len(hits))

	for _, h := range hits {
		it := items[h.ID]
		if it == nil {
			continue
		}

		// Remakes and the like are of a class of their own; having a platform says as much.
		platforms := it.refs(propPlatform)
		if len(platforms) == 0 && !slices.Contains(it.refs(propInstanceOf), videoGame) {
			continue
		}

		m := media.TitleMatch{Title: h.Label}
		if date := it.releaseDate(); len(date) >= 4 {
			m.Year, _ = strconv.Atoi(date[:4])
		}

		for _, p := range platforms {
			if system, ok := systemByItem[p]; ok && !slices.Contains(m.Systems, system) {
				m.Systems = append(m.Systems, system)
			}
		}

		out = append(out, m)
	}

	return out, nil
}
