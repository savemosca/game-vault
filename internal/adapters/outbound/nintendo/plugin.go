package nintendo

import (
	"log/slog"

	"gamevault/internal/application/plugin"
	"gamevault/internal/application/sync"
)

// Plugin is the Nintendo plugin: the digital Switch and Switch 2 games of Nintendo Accounts.
func Plugin(log *slog.Logger) plugin.Plugin {
	return plugin.Plugin{
		ID:      "nintendo",
		Name:    "Nintendo eShop",
		Sources: []sync.Provider{NewProvider(WithLogger(log))},
	}
}
