package auth

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Identity is a person as a single sign-on provider describes them, once the provider's answer was
// verified.
type Identity struct {
	// Issuer is the provider's address: a subject is only unique at its provider.
	Issuer string

	// Subject is the provider's own id for the person: unique and never reused.
	Subject string

	// PreferredUsername is the name the person goes by at the provider. It may change and may not be
	// unique, so it only suggests a username and never gives access.
	PreferredUsername string
	Email             string

	// EmailVerified reports that the provider says the address belongs to the person.
	EmailVerified bool
	Groups        []string
}

// ID identifies the person among every provider.
func (id Identity) ID() string { return id.Issuer + " " + id.Subject }

// anyone in AccessRule.Users lets in everyone the provider signs in.
const anyone = "*"

// AccessRule picks people of a single sign-on provider, such as those who may use Game Vault. A person needs to
// match one entry of either list; an empty rule picks nobody.
type AccessRule struct {
	// Users are subjects or verified email addresses, or "*" for everyone the provider signs in.
	Users []string

	// Groups are values of the provider's groups claim.
	Groups []string
}

// Empty reports whether the rule picks nobody.
func (a AccessRule) Empty() bool { return len(a.Users) == 0 && len(a.Groups) == 0 }

// Allows reports whether the rule picks the person. An address the provider did not verify is
// ignored: at some providers anybody can claim any address.
func (a AccessRule) Allows(id Identity) bool {
	for _, u := range a.Users {
		if u == anyone || u == id.Subject {
			return true
		}

		if id.EmailVerified && id.Email != "" && strings.EqualFold(u, id.Email) {
			return true
		}
	}

	return slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(id.Groups, g) })
}

// fallbackUsername names the user when the provider gives no usable name.
const fallbackUsername = "owner"

var reNotUsername = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Username suggests a valid username: the preferred username, or else the email address, without
// its domain.
func (id Identity) Username() string {
	for _, name := range []string{id.PreferredUsername, id.Email} {
		name, _, _ = strings.Cut(name, "@")

		name = strings.Trim(reNotUsername.ReplaceAllString(name, "-"), "-")
		if len(name) > maxUsername {
			name = name[:maxUsername]
		}

		if reUsername.MatchString(name) {
			return name
		}
	}

	return fallbackUsername
}

// NumberedUsername returns the name itself for 1 and the name with the number after it for the rest,
// still a valid username.
func NumberedUsername(name string, n int) string {
	if n <= 1 {
		return name
	}

	suffix := "-" + strconv.Itoa(n)

	return name[:min(len(name), maxUsername-len(suffix))] + suffix
}
