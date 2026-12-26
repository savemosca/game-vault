package media

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"gamevault/internal/domain/game"
)

func TestMergeTitles(t *testing.T) {
	steam := func(title, id string) TitleMatch {
		return TitleMatch{
			Title:    title,
			ThumbURL: "https://art.test/" + id,
			Links:    game.Links{game.LinkSteam: id},
		}
	}

	t.Run("GIVEN a game one provider dates and another links", func(t *testing.T) {
		got := mergeTitles("example quest", [][]TitleMatch{
			{steam("Example Quest", "1"), steam("Another Example Quest", "2"), steam(`Example Quest "The Demo"`, "3"), steam("Example Quest Original Soundtrack", "4")},
			{{
				Title:   "Example Quest",
				Year:    2001,
				Systems: []string{"PS2"},
			}},
		})

		t.Run("THEN it is one game, closest first, without the link that may be another year's", func(t *testing.T) {
			assert.Equal(t, []TitleMatch{
				{
					Title:    "Example Quest",
					Year:     2001,
					Systems:  []string{"PS2"},
					ThumbURL: "https://art.test/1",
				},
				steam("Another Example Quest", "2"),
			}, got)
		})
	})

	t.Run("GIVEN an original and its remake, and a match that does not say which it is", func(t *testing.T) {
		got := mergeTitles("example quest", [][]TitleMatch{
			{steam("Example Quest", "1")},
			{{
				Title: "Example Quest",
				Year:  1998,
			}, {
				Title: "Example Quest",
				Year:  2019,
			}},
		})

		t.Run("THEN the three stay apart, and the undated one keeps its link", func(t *testing.T) {
			assert.Len(t, got, 3)
			assert.Equal(t, steam("Example Quest", "1"), got[2])
		})
	})

	t.Run("GIVEN no matches", func(t *testing.T) {
		assert.Empty(t, mergeTitles("example", nil))
		assert.Empty(t, mergeTitles("example", [][]TitleMatch{nil, nil}))
	})
}
