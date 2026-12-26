package igdb

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"gamevault/internal/application/media"
	"gamevault/internal/domain/schema"
)

const (
	// titleLimit is how many games a title search asks for.
	titleLimit = 10

	// titleWords is the most words of a title search that go in its query.
	titleWords = 8
)

// searchTitles finds the games whose name has every word of query, the best known first. IGDB's own
// search wants whole words, which somebody typing has not finished: the names are compared instead.
// Editions of a game (version_parent) are left out, since the game itself is listed.
func (c *Client) searchTitles(ctx context.Context, s schema.Settings, query string) ([]media.TitleMatch, error) {
	// An asterisk would be a wildcard.
	words := strings.Fields(strings.ReplaceAll(reUnsafe.ReplaceAllString(query, " "), "*", " "))
	if len(words) == 0 {
		return nil, nil
	}

	var where strings.Builder
	for _, w := range words[:min(len(words), titleWords)] {
		fmt.Fprintf(&where, `name ~ *"%s"* & `, w)
	}

	var games []struct {
		gameJSON

		Platforms []int `json:"platforms"`
	}

	err := c.query(ctx, s, "games", fmt.Sprintf(
		"fields name,first_release_date,cover.image_id,platforms; where %sversion_parent = null; sort total_rating_count desc; limit %d;",
		where.String(), titleLimit), &games)
	if err != nil {
		return nil, err
	}

	out := make([]media.TitleMatch, 0, len(games))

	for _, g := range games {
		m := media.TitleMatch{Title: g.Name}

		if g.FirstReleaseDate != 0 {
			m.Year = time.Unix(g.FirstReleaseDate, 0).UTC().Year()
		}

		if g.Cover.ImageID != "" {
			m.ThumbURL = imageURL("cover_small", g.Cover.ImageID)
		}

		for _, id := range g.Platforms {
			if system, ok := systemByPlatform[id]; ok && !slices.Contains(m.Systems, system) {
				m.Systems = append(m.Systems, system)
			}
		}

		out = append(out, m)
	}

	return out, nil
}
