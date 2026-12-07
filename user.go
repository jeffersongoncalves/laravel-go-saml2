package saml2

import (
	"net/mail"
	"strings"

	"github.com/crewjam/saml"
)

// User is the subject of a validated assertion.
type User struct {
	Tenant       string
	NameID       string
	NameIDFormat string
	SessionIndex string
	AssertionID  string
	// Attributes by Name, and by FriendlyName when the IdP sends one.
	Attributes         map[string][]string
	FriendlyAttributes map[string][]string
	Assertion          *saml.Assertion

	attributeMap map[string][]string
}

func newUser(tenant string, a *saml.Assertion, attributeMap map[string][]string) *User {
	u := &User{
		Tenant:             tenant,
		AssertionID:        a.ID,
		Attributes:         map[string][]string{},
		FriendlyAttributes: map[string][]string{},
		Assertion:          a,
		attributeMap:       attributeMap,
	}
	if a.Subject != nil && a.Subject.NameID != nil {
		u.NameID, u.NameIDFormat = a.Subject.NameID.Value, a.Subject.NameID.Format
	}
	for _, s := range a.AuthnStatements {
		if s.SessionIndex != "" {
			u.SessionIndex = s.SessionIndex
			break
		}
	}
	for _, st := range a.AttributeStatements {
		for _, attr := range st.Attributes {
			for _, v := range attr.Values {
				u.Attributes[attr.Name] = append(u.Attributes[attr.Name], v.Value)
				if attr.FriendlyName != "" {
					u.FriendlyAttributes[attr.FriendlyName] = append(u.FriendlyAttributes[attr.FriendlyName], v.Value)
				}
			}
		}
	}
	return u
}

// Attribute returns the values of an attribute by Name, else by FriendlyName.
func (u *User) Attribute(name string) []string {
	if v, ok := u.Attributes[name]; ok {
		return v
	}
	return u.FriendlyAttributes[name]
}

// First returns the first value of an attribute, or "".
func (u *User) First(name string) string {
	if v := u.Attribute(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Mapped resolves each key of m (nil = Config.AttributeMap) to the values of its first
// candidate attribute that is present; nil when none is.
func (u *User) Mapped(m map[string][]string) map[string][]string {
	if m == nil {
		m = u.attributeMap
	}
	out := make(map[string][]string, len(m))
	for key, candidates := range m {
		out[key] = nil
		for _, c := range candidates {
			if v := u.Attribute(c); len(v) > 0 {
				out[key] = v
				break
			}
		}
	}
	return out
}

// Email returns the mapped "email" attribute, else the NameID when it is an address; lower-cased.
func (u *User) Email() string {
	email := ""
	if v := u.Mapped(nil)["email"]; len(v) > 0 {
		email = v[0]
	}
	if email == "" {
		if _, err := mail.ParseAddress(u.NameID); err == nil && strings.Contains(u.NameID, "@") && !strings.Contains(u.NameID, "<") {
			email = u.NameID
		}
	}
	return strings.ToLower(strings.TrimSpace(email))
}
