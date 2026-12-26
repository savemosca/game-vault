package igdb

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

	t.Run("GIVEN IGDB knowing a game on two systems and on one Game Vault has no name for", func(t *testing.T) {
		f := newFakeIGDB(t)
		f.set(func(f *fakeIGDB) {
			f.titles = `[{"id":1,"name":"Example Quest","first_release_date":1303171200,"cover":{"image_id":"co1"},"platforms":[6,48,14,999999]},` +
				`{"id":2,"name":"Example Quest II"}]`
		})

		c := NewCovers(f.client(time.Now))

		t.Run("WHEN a title is searched with a word cut short and characters IGDB's language reserves", func(t *testing.T) {
			got, err := c.SearchTitles(ctx, `example "que*`, goodSettings)
			require.NoError(t, err)

			t.Run("THEN the games come with their year, cover and systems", func(t *testing.T) {
				assert.Equal(t, []media.TitleMatch{
					{
						Title:    "Example Quest",
						Year:     2011,
						Systems:  []string{"PC", "PS4"},
						ThumbURL: "https://images.igdb.com/igdb/image/upload/t_cover_small/co1.jpg",
					},
					{Title: "Example Quest II"},
				}, got)
			})

			t.Run("AND every word is compared, without the reserved characters", func(t *testing.T) {
				require.Len(t, f.sent("games"), 1)
				assert.Contains(t, f.sent("games")[0], `where name ~ *"example"* & name ~ *"que"* & version_parent = null;`)
			})
		})

		t.Run("WHEN there is nothing left to search", func(t *testing.T) {
			got, err := c.SearchTitles(ctx, `"*"`, goodSettings)

			t.Run("THEN IGDB is not asked", func(t *testing.T) {
				require.NoError(t, err)
				assert.Empty(t, got)
				assert.Len(t, f.sent("games"), 1)
			})
		})
	})
}
