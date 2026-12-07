package saml2_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	laravel "go.laravel.com"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	saml2 "github.com/jeffersongoncalves/laravel-go-saml2"
)

// keyPair generates a throwaway RSA key and self-signed certificate.
func keyPair(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return key, cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type sessions struct{}

func (sessions) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return &saml.Session{
		ID: "s1", Index: "idx-1", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour),
		NameID: "jane@example.com", NameIDFormat: saml2.NameIDFormats["emailAddress"],
		UserEmail: "Jane@Example.com", UserGivenName: "Jane", UserSurname: "Doe",
		CustomAttributes: []saml.Attribute{{Name: "groups", Values: []saml.AttributeValue{{Value: "admins"}, {Value: "devs"}}}},
	}
}

type spStore struct{ md *saml.EntityDescriptor }

func (s *spStore) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if s.md == nil || s.md.EntityID != id {
		return nil, os.ErrNotExist
	}
	return s.md, nil
}

// audience rewrites the assertion audience before the IdP signs it.
type audience string

func (a audience) MakeAssertion(req *saml.IdpAuthnRequest, s *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, s); err != nil {
		return err
	}
	req.Assertion.Conditions.AudienceRestrictions = []saml.AudienceRestriction{{Audience: saml.Audience{Value: string(a)}}}
	return nil
}

type env struct {
	t      *testing.T
	client *laraveltest.Client
	idp    *saml.IdentityProvider
	sps    *spStore
	user   *saml2.User
}

func mustURL(s string) url.URL { u, _ := url.Parse(s); return *u }

func setup(t *testing.T, configure ...func(cfg *saml2.Config)) *env {
	t.Helper()
	key, cert, certPEM := keyPair(t, "idp.test")
	e := &env{t: t, sps: &spStore{}}
	e.idp = &saml.IdentityProvider{
		Key: key, Signer: key, Certificate: cert,
		MetadataURL:             mustURL("https://idp.test/metadata"),
		SSOURL:                  mustURL("https://idp.test/sso"),
		LogoutURL:               mustURL("https://idp.test/slo"),
		ServiceProviderProvider: e.sps, SessionProvider: sessions{},
	}
	pkg := saml2.New(append([]func(cfg *saml2.Config){func(cfg *saml2.Config) {
		cfg.Tenants = []saml2.Tenant{{
			Key: "okta", IdPEntityID: "https://idp.test/metadata", IdPLoginURL: "https://idp.test/sso",
			IdPLogoutURL: "https://idp.test/slo", IdPCertificate: certPEM, NameIDFormat: "emailAddress",
		}}
		cfg.OnSignIn = func(_ *web.Request, u *saml2.User) error { e.user = u; return nil }
	}}, configure...)...)
	e.client = laraveltest.New(t, laravel.Options{Packages: []laravel.Package{pkg}},
		laraveltest.Env(map[string]string{"APP_URL": "https://example.com"}))
	// The IdP trusts the SP metadata the app serves.
	res := e.client.Get("/saml2/okta/metadata").AssertOK().AssertHeaderContains("Content-Type", "text/xml")
	md, err := samlsp.ParseMetadata([]byte(res.Body))
	if err != nil {
		t.Fatal(err)
	}
	e.sps.md = md
	return e
}

// login starts a login at the SP and lets the IdP answer with maker; it returns the form
// the browser would post to the ACS.
func (e *env) login(query string, maker saml.AssertionMaker) url.Values {
	e.t.Helper()
	res := e.client.WithoutRedirects().Get("/saml2/okta/login" + query).AssertStatus(http.StatusFound)
	loc := res.Header.Get("Location")
	if !strings.HasPrefix(loc, "https://idp.test/sso?SAMLRequest=") {
		e.t.Fatalf("login redirected to %q", loc)
	}
	req, err := saml.NewIdpAuthnRequest(e.idp, httptest.NewRequest("GET", loc, nil))
	if err != nil {
		e.t.Fatal(err)
	}
	if err := req.Validate(); err != nil {
		e.t.Fatal(err)
	}
	if maker == nil {
		maker = saml.DefaultAssertionMaker{}
	}
	if err := maker.MakeAssertion(req, sessions{}.GetSession(nil, nil, req)); err != nil {
		e.t.Fatal(err)
	}
	form, err := req.PostBinding()
	if err != nil {
		e.t.Fatal(err)
	}
	return url.Values{"SAMLResponse": {form.SAMLResponse}, "RelayState": {form.RelayState}}
}

// edit decodes the SAMLResponse XML, changes it and re-encodes it.
func edit(t *testing.T, form url.Values, change func(doc *etree.Document)) url.Values {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	change(doc)
	out, _ := doc.WriteToBytes()
	return url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(out)}, "RelayState": {form.Get("RelayState")}}
}

// assertRejected posts form to the ACS and checks it is refused for reason.
func (e *env) assertRejected(form url.Values, browser *laraveltest.Client, reason string) {
	e.t.Helper()
	dispatched := eventtest.New(e.client)
	browser.WithoutRedirects().Post("/saml2/okta/acs", form).
		AssertRedirect("/").AssertSessionPresent("saml2.error").AssertSessionMissing(saml2.SessionNameID)
	if e.user != nil {
		e.t.Fatalf("rejected response logged in %q", e.user.NameID)
	}
	dispatched.AssertDispatched(func(ev saml2.Failed) bool { return ev.Step == "login" && strings.Contains(ev.Reason, reason) })
}

func TestServesSPMetadata(t *testing.T) {
	e := setup(t)
	if e.sps.md.EntityID != "https://example.com/saml2/okta/metadata" {
		t.Errorf("entity ID %q", e.sps.md.EntityID)
	}
	acs := e.sps.md.SPSSODescriptors[0].AssertionConsumerServices
	if len(acs) != 1 || acs[0].Location != "https://example.com/saml2/okta/acs" || acs[0].Binding != saml.HTTPPostBinding {
		t.Errorf("ACS %+v", acs)
	}
	e.client.Get("/saml2/nope/metadata").AssertNotFound()
}

func TestSignedResponseLogsTheUserIn(t *testing.T) {
	e := setup(t)
	dispatched := eventtest.New(e.client)
	form := e.login("?returnTo=/dashboard&login_hint=jane%40example.com", nil)
	if form.Get("RelayState") != "/dashboard" {
		t.Errorf("RelayState %q", form.Get("RelayState"))
	}
	e.client.WithoutRedirects().Post("/saml2/okta/acs", form).
		AssertRedirect("/dashboard").
		AssertSessionHas(saml2.SessionTenant, "okta").
		AssertSessionHas(saml2.SessionNameID, "jane@example.com").
		AssertSessionHas(saml2.SessionIndex, "idx-1")
	u := e.user
	if u == nil || u.NameID != "jane@example.com" || u.Email() != "jane@example.com" {
		t.Fatalf("user %+v", u)
	}
	if g := u.Mapped(nil)["groups"]; !slices.Equal(g, []string{"admins", "devs"}) {
		t.Errorf("groups %v", g)
	}
	if u.First("sn") != "Doe" || u.First("urn:oid:2.5.4.4") != "Doe" {
		t.Errorf("surname by friendly name / name: %v", u.Attributes)
	}
	dispatched.AssertDispatched(func(ev saml2.SignedIn) bool { return ev.Tenant == "okta" && ev.User.NameID == "jane@example.com" })
}

func TestLoginForwardsHintsAndIgnoresForeignReturnTo(t *testing.T) {
	e := setup(t)
	loc := e.client.WithoutRedirects().Get("/saml2/okta/login?returnTo=https://evil.test/&login_hint=jane&x=1").Header.Get("Location")
	u := mustURL(loc)
	q := u.Query()
	if q.Get("RelayState") != "/" || q.Get("login_hint") != "jane" || q.Has("x") {
		t.Errorf("redirect %q", loc)
	}
}

func TestTamperedResponseIsRejected(t *testing.T) {
	e := setup(t)
	form := e.login("", nil)
	e.assertRejected(edit(t, form, func(doc *etree.Document) {
		for _, el := range doc.FindElements("//NameID") {
			el.SetText("admin@example.com")
		}
	}), e.client, "Signature could not be verified")
}

func TestUnsignedResponseIsRejected(t *testing.T) {
	e := setup(t)
	form := e.login("", nil)
	e.assertRejected(edit(t, form, func(doc *etree.Document) {
		for _, el := range doc.FindElements("//Signature") {
			el.Parent().RemoveChild(el)
		}
	}), e.client, "signature element not present")
}

func TestResponseSignedByAnotherKeyIsRejected(t *testing.T) {
	e := setup(t)
	key, cert, _ := keyPair(t, "attacker.test")
	e.idp.Key, e.idp.Signer, e.idp.Certificate = key, key, cert
	e.assertRejected(e.login("", nil), e.client, "Could not verify certificate against trusted certs")
}

func TestWrongAudienceIsRejected(t *testing.T) {
	e := setup(t)
	e.assertRejected(e.login("", audience("https://other-sp.test/metadata")), e.client, "AudienceRestriction")
}

func TestReplayedResponseIsRejected(t *testing.T) {
	e := setup(t)
	form := e.login("", nil)
	e.client.WithoutRedirects().Post("/saml2/okta/acs", form).AssertSessionHas(saml2.SessionNameID, "jane@example.com")
	e.user = nil
	// A second browser that even carries the matching request-tracking cookie.
	var inResponseTo string
	edit(t, form, func(doc *etree.Document) { inResponseTo = doc.Root().SelectAttrValue("InResponseTo", "") })
	attacker := e.client.NewBrowser().WithCookie("saml2_request", "okta|"+inResponseTo)
	e.assertRejected(form, attacker, "assertion has already been used")
}

func TestUnsolicitedResponseIsRejected(t *testing.T) {
	e := setup(t)
	form := e.login("", nil)
	// Another browser, without the request-tracking cookie (login CSRF / stolen response).
	e.assertRejected(form, e.client.NewBrowser(), "`InResponseTo` does not match")
}

func TestResponseForAnotherTenantIsRejected(t *testing.T) {
	e := setup(t)
	form := e.login("", nil)
	var inResponseTo string
	edit(t, form, func(doc *etree.Document) { inResponseTo = doc.Root().SelectAttrValue("InResponseTo", "") })
	e.assertRejected(form, e.client.NewBrowser().WithCookie("saml2_request", "acme|"+inResponseTo), "`InResponseTo` does not match")
}

func TestGarbageResponseIsRejected(t *testing.T) {
	e := setup(t)
	e.login("", nil)
	e.assertRejected(url.Values{"SAMLResponse": {"bm90IHhtbA=="}}, e.client, "invalid xml")
}

func TestLogout(t *testing.T) {
	e := setup(t)
	e.client.WithoutRedirects().Post("/saml2/okta/acs", e.login("", nil))
	res := e.client.WithoutRedirects().Get("/saml2/okta/logout?returnTo=/bye").AssertStatus(http.StatusFound)
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "https://idp.test/slo?SAMLRequest=") {
		t.Errorf("logout redirected to %q", loc)
	}
	// An unsigned / forged logout message never logs the user out.
	e.client.WithoutRedirects().Get("/saml2/okta/sls?SAMLResponse=bm90IHhtbA%3D%3D").AssertSessionPresent("saml2.error")
	e.client.WithoutRedirects().Get("/saml2/okta/sls?SAMLRequest=bm90IHhtbA%3D%3D").AssertSessionPresent("saml2.error")
}

func TestLocalLogoutWithoutIdPLogoutURL(t *testing.T) {
	e := setup(t, func(cfg *saml2.Config) { cfg.Tenants[0].IdPLogoutURL = "" })
	dispatched := eventtest.New(e.client)
	e.client.WithoutRedirects().Post("/saml2/okta/acs", e.login("", nil))
	e.client.WithoutRedirects().Get("/saml2/okta/logout?returnTo=/bye").
		AssertRedirect("/bye").AssertSessionMissing(saml2.SessionNameID)
	dispatched.AssertDispatched(func(ev saml2.SignedOut) bool { return ev.NameID == "jane@example.com" })
}

func TestTenantWithoutCertificateIsRefused(t *testing.T) {
	p, err := saml2.WithConfig(saml2.Config{BaseURL: "https://example.com", Prefix: "saml2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ServiceProvider(&saml2.Tenant{Key: "x", IdPEntityID: "e", IdPLoginURL: "https://idp.test/sso"}); err == nil {
		t.Error("tenant without IdP certificate accepted")
	}
}

func TestSafeRedirect(t *testing.T) {
	p, _ := saml2.WithConfig(saml2.Config{BaseURL: "https://app.example.com", AllowedRedirectHosts: []string{"docs.example.com"}})
	for raw, want := range map[string]string{
		"/dashboard":                    "/dashboard",
		"//evil.test":                   "",
		"/\\evil.test":                  "",
		"https://example.com/a":         "https://example.com/a",
		"https://app.example.com/b":     "https://app.example.com/b",
		"https://docs.example.com/c":    "https://docs.example.com/c",
		"https://evil.test/":            "",
		"javascript:alert(1)":           "",
		"https://example.com.evil.test": "",
	} {
		if got := p.SafeRedirect(raw, "example.com:443"); got != want {
			t.Errorf("SafeRedirect(%q) = %q", raw, got)
		}
	}
}
