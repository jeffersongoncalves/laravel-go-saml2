![Laravel Go SAML2](banners/laravel-go-saml2.png)

# Laravel Go SAML2

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-saml2?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-saml2/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-saml2/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-saml2/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-saml2?style=flat-square)](LICENSE.md)

Multi-tenant SAML 2.0 Service Provider for [Laravel for Go](https://go.laravel.com): one SP, many Identity Providers (Okta, Entra ID, Google Workspace, ADFS, Keycloak...), each reached by its key in the URL.

Go port of [jeffersongoncalves/laravel-saml2](https://github.com/jeffersongoncalves/laravel-saml2). It builds on [crewjam/saml](https://github.com/crewjam/saml), which does all the XML signature verification, canonicalization, decryption and assertion checks. This package never parses or verifies SAML XML itself.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-saml2
```

```go
import saml2 "github.com/jeffersongoncalves/laravel-go-saml2"

laravel.Options{
	Packages: []laravel.Package{saml2.New(func(cfg *saml2.Config) {
		cfg.Tenants = []saml2.Tenant{{
			Key:            "okta",
			IdPEntityID:    "http://www.okta.com/exk123",
			IdPLoginURL:    "https://acme.okta.com/app/acme/exk123/sso/saml",
			IdPLogoutURL:   "https://acme.okta.com/app/acme/exk123/slo/saml",
			IdPCertificate: os.Getenv("OKTA_CERT"), // PEM or base64
			NameIDFormat:   "emailAddress",
		}}
		cfg.OnSignIn = func(r *web.Request, u *saml2.User) error {
			user, err := findOrCreateUser(r, u.Email(), u.Mapped(nil)["name"])
			if err != nil {
				return err
			}
			return auth.Login(r, user, false)
		}
		cfg.OnSignOut = func(r *web.Request) error { return auth.Logout(r) }
	})},
}
```

Instead of the four IdP fields, a tenant may carry the IdP metadata XML in `IdPMetadata`. To load tenants from a database, set `cfg.ResolveTenant(ctx, key)`.

## Routes

| Method | Path | Name | |
|---|---|---|---|
| GET | `/saml2/{tenant}/metadata` | `saml2.metadata` | SP metadata to give to the IdP |
| GET | `/saml2/{tenant}/login` | `saml2.login` | Sends the user to the IdP (`?returnTo=`, `?force=1`, `?login_hint=`) |
| POST | `/saml2/{tenant}/acs` | `saml2.acs` | Assertion Consumer Service |
| GET | `/saml2/{tenant}/logout` | `saml2.logout` | SP-initiated Single Logout (`?returnTo=`) |
| GET, POST | `/saml2/{tenant}/sls` | `saml2.sls` | Single Logout Service |

The routes are in the web group. ACS and SLS skip CSRF verification, because the IdP posts them cross-site and the signatures protect them. `saml2.From(r).URLs(tenant)` returns the absolute URLs for the IdP administrator.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SAML2_BASE_URL` | `APP_URL` | Public URL used in the SP URLs (set it behind a proxy) |
| `SAML2_SP_ENTITY_ID` | tenant metadata URL | SP entity ID |
| `SAML2_SP_X509_CERT` / `SAML2_SP_PRIVATE_KEY` | | SP certificate and key (PEM or file path): decrypts encrypted assertions, signs requests |
| `SAML2_SIGN_REQUESTS` | `false` | Sign AuthnRequests and LogoutRequests (RSA-SHA256) |
| `SAML2_ALLOW_IDP_INITIATED` | `false` | Accept unsolicited (IdP-initiated) responses |
| `SAML2_LOGIN_REDIRECT` / `SAML2_LOGOUT_REDIRECT` / `SAML2_ERROR_REDIRECT` | `/` | Fallback destinations |

In code: `Prefix` (`saml2`), `Routes` (`true`), `AllowedRedirectHosts`, `LoginQueryParameters` (`login_hint`, `domain_hint`), `AttributeMap` (email, name, first_name, last_name, groups), `InvalidateSession` (`true`), `ReplayCache`, `Tenants`, `ResolveTenant`, `OnSignIn`, `OnSignOut`.

## The user

```go
u.NameID, u.NameIDFormat, u.SessionIndex, u.AssertionID
u.Attribute("groups")          // by Name, else FriendlyName
u.First("mail")
u.Mapped(nil)["first_name"]    // AttributeMap candidates
u.Email()                      // mapped email, else an email NameID; lower-cased
```

After a login the session holds `saml2.tenant`, `saml2.name_id`, `saml2.name_id_format` and `saml2.session_index`.

## Events

Dispatched with `event.Dispatch`: `saml2.SignedIn{Tenant, User}`, `saml2.SignedOut{Tenant, NameID, SessionIndex}` and `saml2.Failed{Tenant, Step, Reason}`. A failed response redirects to the error URL and flashes `saml2.error`; the real reason is logged at warning level and is in `Failed.Reason`.

## Security

- Responses must be signed by the tenant's IdP certificate. A tenant without a certificate is refused.
- Audience, Destination, Issuer, time conditions and `InResponseTo` are checked by crewjam/saml.
- Each AuthnRequest ID is kept in an encrypted cookie (`SameSite=None; Secure` over HTTPS, so it survives the IdP's cross-site POST). A response must answer a request this browser started for the same tenant, unless `AllowIDPInitiated` is on.
- Assertion IDs are recorded and a replayed assertion is refused. The default replay cache is in memory, so with several servers, set `ReplayCache` to a shared store.
- `returnTo` and `RelayState` are followed only when relative or pointing at the app's host or `AllowedRedirectHosts`.
- Logout requests and responses from the IdP must be signed. Logout responses must answer a request this browser sent.

## Differences from the PHP package

- Tenants are configured in Go (`Tenants` or `ResolveTenant`) instead of an Eloquent model, and the `saml2:*` tenant and certificate commands aren't ported.
- Logging the user in or out is done by the `OnSignIn` / `OnSignOut` hooks, because event listeners don't receive the request. The events are still dispatched.
- Unsolicited responses are refused by default (`SAML2_ALLOW_IDP_INITIATED`). The PHP toolkit accepted them.
- Errors are returned as Go `error` values where the PHP package returned `null`.
- The organization and contact blocks of the SP metadata, and metadata signing, aren't ported.

## Testing

```bash
go test ./...
```

The tests run a real round trip against a crewjam/saml IdentityProvider with throwaway keys.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
