package notify

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"gamevault/internal/application/health"
	"gamevault/internal/domain/connection"
)

func TestTexts_sameKeysInEveryLanguage(t *testing.T) {
	t.Run("GIVEN the texts of every language", func(t *testing.T) {
		en := texts["en"]

		t.Run("THEN they are the languages a connection can choose", func(t *testing.T) {
			assert.ElementsMatch(t, connection.Languages(), slices.Collect(maps.Keys(texts)))
		})

		t.Run("AND every key exists in all of them, never empty", func(t *testing.T) {
			for lang, own := range texts {
				for k := range en {
					assert.NotEmpty(t, own[k], "%s is missing %s", lang, k)
				}

				for k := range own {
					assert.Contains(t, en, k, "en is missing %s, which %s has", k, lang)
				}
			}
		})

		t.Run("AND every Health reason has a text, the connector's pause included", func(t *testing.T) {
			for _, r := range health.Reasons() {
				assert.Contains(t, en, "reason."+string(r))
			}

			assert.Contains(t, en, "reason.connector_paused")
		})
	})
}

func TestText_fallsBack(t *testing.T) {
	assert.Equal(t, "in 3 days", text("en", "days.other", 3))
	assert.Equal(t, "en 3 días", text("es", "days.other", 3))
	assert.Equal(t, "tra 3 giorni", text("it", "days.other", 3))
	assert.Equal(t, "in 3 days", text("fr", "days.other", 3), "an unknown language is English")
	assert.Equal(t, "no.such.key", text("es", "no.such.key"), "an unknown key shows itself")
}

func TestFillParams(t *testing.T) {
	assert.Equal(t, "Only 2 GB free (5%)", fillParams("Only {{free}} free ({{percent}}%)", map[string]string{
		"free":    "2 GB",
		"percent": "5",
	}))
	assert.Equal(t, "No backup in  days", fillParams("No backup in {{days}} days", nil), "a missing param leaves nothing behind")
}
