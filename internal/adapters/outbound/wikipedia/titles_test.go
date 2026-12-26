package wikipedia

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gamevault/internal/application/media"
)

func TestSearchTitles(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("GIVEN a word that names games, a series, a soundtrack and a town", func(t *testing.T) {
		f := newFakeWiki(t)
		f.entities["Q1"] = entity{
			description: "2011 puzzle video game",
			labels:      map[string]string{"en": "Example Quest"},
			claims: map[string][]string{
				"P31":  {videoGame},
				"P400": {windows, ps4},
			},
			dates: []string{"+2011-04-19T00:00:00Z"},
		}
		f.entities["Q2"] = entity{
			description: "2020 video game remake",
			labels:      map[string]string{"en": "Example Quest Again"},
			claims:      map[string][]string{"P400": {ps4}},
		}
		f.entities["Q3"] = entity{
			description: "video game series",
			labels:      map[string]string{"en": "Example Quest"},
		}
		f.entities["Q4"] = entity{
			description: "2011 video game soundtrack",
			labels:      map[string]string{"en": "Example Quest"},
		}
		f.entities["Q5"] = entity{
			description: "town in an invented country",
			labels:      map[string]string{"en": "Example"},
		}
		f.searches["en:exam"] = []string{"Q5", "Q3", "Q1", "Q4", "Q2"}

		t.Run("WHEN the start of the word is searched", func(t *testing.T) {
			got, err := f.details().SearchTitles(ctx, "exam", nil)
			require.NoError(t, err)

			t.Run("THEN only the games are proposed, with their year and systems", func(t *testing.T) {
				assert.Equal(t, []media.TitleMatch{
					{
						Title:   "Example Quest",
						Year:    2011,
						Systems: []string{"PC", "PS4"},
					},
					{
						Title:   "Example Quest Again",
						Systems: []string{"PS4"},
					},
				}, got)
			})
		})
	})
}
