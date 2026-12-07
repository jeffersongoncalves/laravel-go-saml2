// Package saml2 is a multi-tenant SAML 2.0 Service Provider for Laravel for Go.
//
// Every Identity Provider is a Tenant reached by its key in the URLs:
//
//	GET       /saml2/{tenant}/metadata  saml2.metadata  SP metadata for the IdP
//	GET       /saml2/{tenant}/login     saml2.login     AuthnRequest (HTTP-Redirect)
//	POST      /saml2/{tenant}/acs       saml2.acs       Assertion Consumer Service
//	GET       /saml2/{tenant}/logout    saml2.logout    SP-initiated Single Logout
//	GET|POST  /saml2/{tenant}/sls       saml2.sls       Single Logout Service
//
// All SAML processing (XML signatures, canonicalization, decryption, audience,
// destination, time and replay checks) is done by github.com/crewjam/saml.
package saml2

import (
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	dsig "github.com/russellhaering/goxmldsig"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/event"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Session keys written after a successful login.
const (
	SessionTenant       = "saml2.tenant"
	SessionNameID       = "saml2.name_id"
	SessionNameIDFormat = "saml2.name_id_format"
	SessionIndex        = "saml2.session_index"
)

// trackCookie binds a SAML response to the request this browser started.
const trackCookie = "saml2_request"

// NameIDFormats maps short names to their URNs.
var NameIDFormats = map[string]string{
	"persistent":                 "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
	"transient":                  "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
	"emailAddress":               "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
	"unspecified":                "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
	"X509SubjectName":            "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
	"WindowsDomainQualifiedName": "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName",
	"kerberos":                   "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
	"entity":                     "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
}

// Tenant is one Identity Provider.
type Tenant struct {
	Key            string // used in the URLs, e.g. "okta" → /saml2/okta/login
	IdPEntityID    string
	IdPLoginURL    string // SingleSignOnService (HTTP-Redirect)
	IdPLogoutURL   string // SingleLogoutService; "" = local logout only
	IdPCertificate string // signing certificate(s): PEM (several for rollover) or base64 DER
	// IdPMetadata is the IdP metadata XML. When set it replaces the four IdP fields above.
	IdPMetadata   []byte
	NameIDFormat  string // short name (see NameIDFormats) or URN, default "persistent"
	RelayStateURL string // where to send users after login when no returnTo is given
}

// NameIDFormatURN returns the full NameID format URN.
func (t Tenant) NameIDFormatURN() string {
	f := cmp.Or(t.NameIDFormat, "persistent")
	return cmp.Or(NameIDFormats[f], f)
}

// Config holds the package settings.
type Config struct {
	Routes bool   // register the routes, default true
	Prefix string // route prefix, default "saml2"
	// BaseURL is the public URL of the app (SAML2_BASE_URL), default APP_URL.
	BaseURL string
	// SPEntityID is the SP entity ID (SAML2_SP_ENTITY_ID), default the tenant metadata URL.
	SPEntityID string
	// SPCertificate / SPPrivateKey: PEM or a file path (SAML2_SP_X509_CERT, SAML2_SP_PRIVATE_KEY).
	// Needed to decrypt encrypted assertions and to sign requests.
	SPCertificate string
	SPPrivateKey  string
	// SignRequests signs AuthnRequests and LogoutRequests with RSA-SHA256 (SAML2_SIGN_REQUESTS).
	SignRequests bool
	// AllowIDPInitiated accepts unsolicited responses (SAML2_ALLOW_IDP_INITIATED), default false.
	AllowIDPInitiated bool

	LoginRedirect        string   // SAML2_LOGIN_REDIRECT, default "/"
	LogoutRedirect       string   // SAML2_LOGOUT_REDIRECT, default "/"
	ErrorRedirect        string   // SAML2_ERROR_REDIRECT, default "/"
	AllowedRedirectHosts []string // extra hosts allowed in returnTo / RelayState
	LoginQueryParameters []string // forwarded from /login to the IdP, default login_hint, domain_hint
	AttributeMap         map[string][]string
	InvalidateSession    bool // on logout, default true (else only the saml2.* keys are forgotten)

	// ReplayCache refuses an assertion ID seen before. Default: in memory (one process only).
	ReplayCache saml.AssertionReplayCache

	Tenants []Tenant
	// ResolveTenant, when set, replaces the Tenants lookup (e.g. a database). Return nil for unknown.
	ResolveTenant func(ctx context.Context, key string) (*Tenant, error)

	// OnSignIn runs after a valid response: find or create your user and auth.Login(r, ...).
	// An error aborts the login (server error).
	OnSignIn func(r *web.Request, u *User) error
	// OnSignOut runs on logout before the session is cleared, e.g. auth.Logout(r).
	OnSignOut func(r *web.Request) error
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{
		Routes:               true,
		Prefix:               "saml2",
		LoginRedirect:        "/",
		LogoutRedirect:       "/",
		ErrorRedirect:        "/",
		LoginQueryParameters: []string{"login_hint", "domain_hint"},
		InvalidateSession:    true,
		AttributeMap: map[string][]string{
			"email":      {"email", "mail", "emailAddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"},
			"name":       {"name", "displayName", "http://schemas.microsoft.com/identity/claims/displayname", "urn:oid:2.16.840.1.113730.3.1.241"},
			"first_name": {"firstName", "givenName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "urn:oid:2.5.4.42"},
			"last_name":  {"lastName", "surname", "sn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "urn:oid:2.5.4.4"},
			"groups":     {"groups", "memberOf", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"},
		},
	}
}

// Events dispatched with event.Dispatch.
type (
	// SignedIn: a response was validated (after OnSignIn).
	SignedIn struct {
		Tenant string
		User   *User
	}
	// SignedOut: the user was logged out locally (SP- or IdP-initiated).
	SignedOut struct{ Tenant, NameID, SessionIndex string }
	// Failed: a response (Step "login") or logout message (Step "logout") was rejected.
	Failed struct{ Tenant, Step, Reason string }
)

// Package is the registered SAML2 service provider.
type Package struct {
	configure []func(cfg *Config)
	config    Config
	key       crypto.Signer
	cert      *x509.Certificate
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// WithConfig returns a package from cfg, without the framework (e.g. to build service providers).
func WithConfig(cfg Config) (*Package, error) {
	p := &Package{}
	return p, p.apply(cfg)
}

func (p *Package) apply(cfg Config) error {
	if cfg.ReplayCache == nil {
		cfg.ReplayCache = samlsp.NewMemoryReplayCache(100_000)
	}
	p.config, p.key, p.cert = cfg, nil, nil
	if cfg.SPCertificate != "" || cfg.SPPrivateKey != "" {
		key, cert, err := loadKeyPair(cfg.SPPrivateKey, cfg.SPCertificate)
		if err != nil {
			return fmt.Errorf("saml2: SP key pair: %w", err)
		}
		p.key, p.cert = key, cert
	}
	if cfg.SignRequests && p.key == nil {
		return errors.New("saml2: SignRequests needs SPPrivateKey and SPCertificate")
	}
	return nil
}

// Config returns the resolved settings.
func (p *Package) Config() Config { return p.config }

// Register reads SAML2_* and adds the routes.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.BaseURL = env.String("SAML2_BASE_URL", app.Config().App.URL)
	cfg.SPEntityID = env.String("SAML2_SP_ENTITY_ID", "")
	cfg.SPCertificate = env.String("SAML2_SP_X509_CERT", "")
	cfg.SPPrivateKey = env.String("SAML2_SP_PRIVATE_KEY", "")
	cfg.SignRequests = env.Bool("SAML2_SIGN_REQUESTS", false)
	cfg.AllowIDPInitiated = env.Bool("SAML2_ALLOW_IDP_INITIATED", false)
	cfg.LoginRedirect = env.String("SAML2_LOGIN_REDIRECT", cfg.LoginRedirect)
	cfg.LogoutRedirect = env.String("SAML2_LOGOUT_REDIRECT", cfg.LogoutRedirect)
	cfg.ErrorRedirect = env.String("SAML2_ERROR_REDIRECT", cfg.ErrorRedirect)
	for _, c := range p.configure {
		c(&cfg)
	}
	if err := p.apply(cfg); err != nil {
		return err
	}
	app.Services(p)
	if cfg.Routes {
		app.Web(func(route *routing.Router, _ *config.Config) {
			route.Prefix("/" + strings.Trim(cfg.Prefix, "/")).Group(func(route *routing.Router) {
				route.Get("/{tenant}/metadata", p.Metadata).Name("saml2.metadata")
				route.Get("/{tenant}/login", p.Login).Name("saml2.login")
				route.Get("/{tenant}/logout", p.Logout).Name("saml2.logout")
				// The IdP posts cross-site: no CSRF token, signatures protect these.
				route.Post("/{tenant}/acs", p.ACS).Name("saml2.acs").Without(middleware.ValidateCSRFToken{})
				route.Match([]string{"GET", "POST"}, "/{tenant}/sls", p.SLS).Name("saml2.sls").Without(middleware.ValidateCSRFToken{})
			})
		})
	}
	return nil
}

// From resolves the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Tenant finds a tenant by key; nil when unknown.
func (p *Package) Tenant(ctx context.Context, key string) (*Tenant, error) {
	if p.config.ResolveTenant != nil {
		return p.config.ResolveTenant(ctx, key)
	}
	for _, t := range p.config.Tenants {
		if t.Key == key {
			return &t, nil
		}
	}
	return nil, nil
}

// URLs are the SP endpoints of a tenant, to give to the IdP administrator.
type URLs struct{ EntityID, ACS, SLS, Metadata, Login, Logout string }

// URLs returns the absolute SP URLs of t.
func (p *Package) URLs(t *Tenant) URLs {
	base := strings.TrimRight(p.config.BaseURL, "/") + "/" + strings.Trim(p.config.Prefix, "/") + "/" + url.PathEscape(t.Key) + "/"
	return URLs{
		EntityID: cmp.Or(p.config.SPEntityID, base+"metadata"),
		ACS:      base + "acs",
		SLS:      base + "sls",
		Metadata: base + "metadata",
		Login:    base + "login",
		Logout:   base + "logout",
	}
}

// ServiceProvider builds the crewjam/saml service provider of t.
func (p *Package) ServiceProvider(t *Tenant) (*saml.ServiceProvider, error) {
	u := p.URLs(t)
	idp, err := idpMetadata(t)
	if err != nil {
		return nil, fmt.Errorf("saml2: tenant %q: %w", t.Key, err)
	}
	sp := &saml.ServiceProvider{
		EntityID:                         u.EntityID,
		Key:                              p.key,
		Certificate:                      p.cert,
		IDPMetadata:                      idp,
		AuthnNameIDFormat:                saml.NameIDFormat(t.NameIDFormatURN()),
		AllowIDPInitiated:                p.config.AllowIDPInitiated,
		ReplayCache:                      p.config.ReplayCache,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		LogoutBindings:                   []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
	}
	if p.config.SignRequests {
		sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	}
	for dst, raw := range map[*url.URL]string{&sp.MetadataURL: u.Metadata, &sp.AcsURL: u.ACS, &sp.SloURL: u.SLS} {
		parsed, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		*dst = *parsed
	}
	return sp, nil
}

// idpMetadata parses t.IdPMetadata or builds the metadata from the tenant fields.
// A tenant without a signing certificate is refused: responses must be signed.
func idpMetadata(t *Tenant) (*saml.EntityDescriptor, error) {
	if len(t.IdPMetadata) > 0 {
		md, err := samlsp.ParseMetadata(t.IdPMetadata)
		if err != nil {
			return nil, err
		}
		if len(md.IDPSSODescriptors) == 0 || len(md.IDPSSODescriptors[0].KeyDescriptors) == 0 {
			return nil, errors.New("IdP metadata has no IDPSSODescriptor with a certificate")
		}
		return md, nil
	}
	if t.IdPEntityID == "" || t.IdPLoginURL == "" {
		return nil, errors.New("IdPEntityID and IdPLoginURL are required")
	}
	certs, err := certificates(t.IdPCertificate)
	if err != nil {
		return nil, err
	}
	d := saml.IDPSSODescriptor{SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: t.IdPLoginURL}}}
	d.ProtocolSupportEnumeration = "urn:oasis:names:tc:SAML:2.0:protocol"
	for _, c := range certs {
		d.KeyDescriptors = append(d.KeyDescriptors, saml.KeyDescriptor{Use: "signing", KeyInfo: saml.KeyInfo{
			X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(c.Raw)}}},
		}})
	}
	if t.IdPLogoutURL != "" {
		d.SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: t.IdPLogoutURL}}
	}
	return &saml.EntityDescriptor{EntityID: t.IdPEntityID, IDPSSODescriptors: []saml.IDPSSODescriptor{d}}, nil
}

// certificates parses PEM blocks, or a bare base64 DER certificate.
func certificates(v string) ([]*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(v))
	if len(rest) == 0 {
		return nil, errors.New("IdPCertificate is required")
	}
	var ders [][]byte
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		ders = append(ders, block.Bytes)
	}
	if len(ders) == 0 {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
		if err != nil {
			return nil, fmt.Errorf("IdPCertificate: %w", err)
		}
		ders = [][]byte{der}
	}
	certs := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("IdPCertificate: %w", err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// loadKeyPair reads the SP key and certificate (PEM or file path).
func loadKeyPair(keyValue, certValue string) (crypto.Signer, *x509.Certificate, error) {
	keyPEM, err := readPEM(keyValue)
	if err != nil {
		return nil, nil, err
	}
	certPEM, err := readPEM(certValue)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	cb, _ := pem.Decode(certPEM)
	if kb == nil || cb == nil {
		return nil, nil, errors.New("both the private key and the certificate must be PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if k, err := x509.ParsePKCS1PrivateKey(kb.Bytes); err == nil {
		return k, cert, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("unsupported private key type")
	}
	return signer, cert, nil
}

func readPEM(v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	if v == "" || strings.Contains(v, "-----BEGIN") {
		return []byte(v), nil
	}
	return os.ReadFile(v)
}

// SafeRedirect returns raw when it is a relative path or an http(s) URL on host, BaseURL's
// host or AllowedRedirectHosts; otherwise "" (no open redirects).
func (p *Package) SafeRedirect(raw, host string) string {
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, "/\\") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	allowed := append([]string{hostOnly(host)}, p.config.AllowedRedirectHosts...)
	if b, err := url.Parse(p.config.BaseURL); err == nil && b.Hostname() != "" {
		allowed = append(allowed, b.Hostname())
	}
	if slices.ContainsFunc(allowed, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }) {
		return raw
	}
	return ""
}

func hostOnly(h string) string {
	if u, err := url.Parse("//" + h); err == nil {
		return u.Hostname()
	}
	return h
}

// tenant resolves {tenant} and its service provider; a nil response means OK.
func (p *Package) tenant(r *web.Request) (*Tenant, *saml.ServiceProvider, *web.Response) {
	t, err := p.Tenant(r, r.PathValue("tenant"))
	if err != nil {
		return nil, nil, web.Fail(err)
	}
	if t == nil {
		return nil, nil, web.Abort(http.StatusNotFound)
	}
	sp, err := p.ServiceProvider(t)
	if err != nil {
		return nil, nil, web.Fail(err)
	}
	return t, sp, nil
}

// Metadata serves the SP metadata XML.
func (p *Package) Metadata(r *web.Request) *web.Response {
	_, sp, res := p.tenant(r)
	if res != nil {
		return res
	}
	body, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return web.Fail(err)
	}
	res = web.Text(xml.Header + string(body))
	res.Header.Set("Content-Type", "text/xml; charset=utf-8")
	return res
}

// Login redirects to the IdP with an AuthnRequest. Query: returnTo, force=1, login_hint...
func (p *Package) Login(r *web.Request) *web.Response {
	t, sp, res := p.tenant(r)
	if res != nil {
		return res
	}
	q := r.URL.Query()
	returnTo := cmp.Or(p.SafeRedirect(q.Get("returnTo"), r.Host), t.RelayStateURL, p.config.LoginRedirect)
	if f := q.Get("force"); f == "1" || f == "true" {
		force := true
		sp.ForceAuthn = &force
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return web.Fail(err)
	}
	u, err := req.Redirect(returnTo, sp)
	if err != nil {
		return web.Fail(err)
	}
	extra := url.Values{}
	for _, name := range p.config.LoginQueryParameters {
		if v := q.Get(name); v != "" {
			extra.Set(name, v)
		}
	}
	if len(extra) > 0 {
		u.RawQuery += "&" + extra.Encode() // after the signed part, which stays intact
	}
	return web.Redirect(u.String()).WithCookie(p.track(r, t, req.ID))
}

// ACS validates the posted SAMLResponse and logs the user in.
func (p *Package) ACS(r *web.Request) *web.Response {
	t, sp, res := p.tenant(r)
	if res != nil {
		return res
	}
	if err := r.Request.ParseForm(); err != nil {
		return p.failed(r, t, "login", err)
	}
	assertion, err := sp.ParseResponse(r.Request, p.trackedIDs(r, t))
	if err != nil {
		return p.failed(r, t, "login", err)
	}
	u := newUser(t.Key, assertion, p.config.AttributeMap)
	s := r.Session()
	s.Regenerate()
	s.Put(SessionTenant, t.Key)
	s.Put(SessionNameID, u.NameID)
	s.Put(SessionNameIDFormat, u.NameIDFormat)
	s.Put(SessionIndex, u.SessionIndex)
	if p.config.OnSignIn != nil {
		if err := p.config.OnSignIn(r, u); err != nil {
			return web.Fail(err)
		}
	}
	if err := event.Dispatch(r, SignedIn{Tenant: t.Key, User: u}); err != nil {
		return web.Fail(err)
	}
	to := cmp.Or(p.SafeRedirect(r.Request.PostForm.Get("RelayState"), r.Host), t.RelayStateURL, p.config.LoginRedirect)
	return web.Redirect(to).WithCookie(p.untrack(r))
}

// Logout starts SP-initiated Single Logout, or logs out locally when the tenant
// has no IdPLogoutURL (or no SAML session).
func (p *Package) Logout(r *web.Request) *web.Response {
	t, sp, res := p.tenant(r)
	if res != nil {
		return res
	}
	returnTo := cmp.Or(p.SafeRedirect(r.URL.Query().Get("returnTo"), r.Host), p.config.LogoutRedirect)
	s := r.Session()
	nameID, _ := s.Value[string](SessionNameID)
	index, _ := s.Value[string](SessionIndex)
	if t.IdPLogoutURL == "" || nameID == "" {
		if err := p.logoutLocally(r, t, nameID, index); err != nil {
			return web.Fail(err)
		}
		return web.Redirect(returnTo)
	}
	var opts []saml.LogoutRequestOption
	if index != "" {
		opts = append(opts, saml.WithSessionIndex(index))
	}
	req, err := sp.MakeLogoutRequest(sp.GetSLOBindingLocation(saml.HTTPRedirectBinding), nameID, opts...)
	if err != nil {
		return web.Fail(err)
	}
	u, err := sp.RedirectLogoutRequestURL(req, returnTo)
	if err != nil {
		return web.Fail(err)
	}
	return web.Redirect(u.String()).WithCookie(p.track(r, t, req.ID))
}

// SLS handles a LogoutRequest from the IdP, or the LogoutResponse to ours.
func (p *Package) SLS(r *web.Request) *web.Response {
	t, sp, res := p.tenant(r)
	if res != nil {
		return res
	}
	if err := r.Request.ParseForm(); err != nil {
		return p.failed(r, t, "logout", err)
	}
	if r.Request.Form.Get("SAMLRequest") != "" {
		req, err := sp.ValidateLogoutRequest(r.Request)
		if err != nil {
			return p.failed(r, t, "logout", err)
		}
		nameID := ""
		if req.NameID != nil {
			nameID = req.NameID.Value
		}
		index := ""
		if req.SessionIndex != nil {
			index = req.SessionIndex.Value
		}
		if err := p.logoutLocally(r, t, nameID, index); err != nil {
			return web.Fail(err)
		}
		u, err := sp.MakeRedirectLogoutResponse(req.ID, r.Request.Form.Get("RelayState"))
		if err != nil {
			return web.Fail(err)
		}
		return web.Redirect(u.String())
	}
	if _, err := sp.ParseLogoutResponse(r.Request, p.trackedIDs(r, t)); err != nil {
		return p.failed(r, t, "logout", err)
	}
	nameID, _ := r.Session().Value[string](SessionNameID)
	index, _ := r.Session().Value[string](SessionIndex)
	if err := p.logoutLocally(r, t, nameID, index); err != nil {
		return web.Fail(err)
	}
	to := cmp.Or(p.SafeRedirect(r.Request.Form.Get("RelayState"), r.Host), p.config.LogoutRedirect)
	return web.Redirect(to).WithCookie(p.untrack(r))
}

func (p *Package) logoutLocally(r *web.Request, t *Tenant, nameID, index string) error {
	if err := event.Dispatch(r, SignedOut{Tenant: t.Key, NameID: nameID, SessionIndex: index}); err != nil {
		return err
	}
	if p.config.OnSignOut != nil {
		if err := p.config.OnSignOut(r); err != nil {
			return err
		}
	}
	if p.config.InvalidateSession {
		r.Session().Invalidate()
	} else {
		r.Session().Forget(SessionTenant, SessionNameID, SessionNameIDFormat, SessionIndex)
	}
	return nil
}

// failed logs the real cause, dispatches Failed and redirects to ErrorRedirect with a flash.
func (p *Package) failed(r *web.Request, t *Tenant, step string, err error) *web.Response {
	reason := err.Error()
	if ire, ok := errors.AsType[*saml.InvalidResponseError](err); ok && ire.PrivateErr != nil {
		reason = ire.PrivateErr.Error()
	}
	slog.WarnContext(r, "[saml2] "+step+" failed", "tenant", t.Key, "reason", reason)
	if err := event.Dispatch(r, Failed{Tenant: t.Key, Step: step, Reason: reason}); err != nil {
		return web.Fail(err)
	}
	r.Session().Flash("saml2.error", reason)
	return web.Redirect(p.config.ErrorRedirect).WithCookie(p.untrack(r))
}

// track remembers the request ID in an (encrypted) cookie that survives the IdP's
// cross-site POST (SameSite=None over HTTPS).
func (p *Package) track(r *web.Request, t *Tenant, id string) *http.Cookie {
	c := &http.Cookie{Name: trackCookie, Value: t.Key + "|" + id, Path: "/", MaxAge: 600, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if r.IsSecure() {
		c.Secure, c.SameSite = true, http.SameSiteNoneMode
	}
	return c
}

func (p *Package) untrack(r *web.Request) *http.Cookie {
	c := p.track(r, &Tenant{}, "")
	c.Value, c.MaxAge = "", -1
	return c
}

// trackedIDs returns the request IDs this browser started for t.
func (p *Package) trackedIDs(r *web.Request, t *Tenant) []string {
	v := r.CookieValue(trackCookie)
	i := strings.LastIndex(v, "|")
	if i < 0 || v[:i] != t.Key || v[i+1:] == "" {
		return nil
	}
	return []string{v[i+1:]}
}
