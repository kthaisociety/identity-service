// Package handlers is the HTTP layer: one router per listener (docs/adr/0003).
package handlers

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/googleauth"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/rs/cors"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type oidcProvider interface {
	http.Handler
	op.SessionEnder
	op.Configuration
}

// Deps holds the services used by the public and internal routers.
// Provider runs OIDC with apps; AuthStore holds KTHAIS state; Google verifies the person;
// AuthCallbackURL returns to that protocol after login; Issuer is identity's configured public origin.
type Deps struct {
	PingDB         func(ctx context.Context) error
	ServiceSecret  string
	TrustedProxies []string
	Provider       oidcProvider
	AuthStore      *oidcprovider.Store
	Google         interface {
		AuthURL(string) string
		Exchange(context.Context, string) (googleauth.Identity, error)
	}
	AuthCallbackURL func(context.Context, string) string
	Issuer          string
}

// NewPublicRouter serves what browsers and apps reach from the internet: the sign-in flow. Nothing that
// manages users or holds admin rights belongs here. ZITADEL handles OIDC routes;
// our handlers identify the user through an existing session or Google.
func NewPublicRouter(d Deps) *gin.Engine {
	r := gin.New()
	// Trust only the proxy addresses resolved at startup. nil uses the TCP peer.
	if err := r.SetTrustedProxies(d.TrustedProxies); err != nil {
		panic("invalid trusted proxy address")
	}
	r.RemoteIPHeaders = []string{"X-Forwarded-For"}
	// Request URLs and headers can contain codes or credentials.
	r.Use(failureLogging("public"), safeRecovery())

	r.GET("/health", health(d.PingDB))
	if d.Provider != nil {
		limit := signInRateLimit(d.AuthStore)
		r.GET("/authorize", limit, func(c *gin.Context) {
			oversized, status, category := oidcprovider.CheckAuthorizeQuery(c.Request.URL.RawQuery)
			if status != 0 {
				reject(c, status, category)
				return
			}
			// A separate cookie name for each request lets two first-time tabs
			// keep their bindings even when both /authorize calls arrive at once.
			requestID := uuid.NewString()
			browserValue, err := oidcprovider.NewBrowserBinding()
			if err != nil {
				reject(c, http.StatusInternalServerError, "authorization_browser_failed")
				return
			}
			ctx := oidcprovider.WithBrowserBinding(c.Request.Context(), browserValue)
			ctx = oidcprovider.WithAuthRequestID(ctx, requestID)
			if oversized {
				ctx = oidcprovider.WithOversizedAuthorizeParam(ctx)
			}
			ctx = oidcprovider.WithAuthRequestHooks(ctx, oidcprovider.AuthRequestHooks{
				Created: func() {
					http.SetCookie(c.Writer, identityCookie(d, browserCookieName(d, requestID), browserValue, "/", int(oidcprovider.AuthRequestLifetime.Seconds())))
				},
				Rejected: func(category string) { markFailure(c, category) },
			})
			c.Request = c.Request.WithContext(ctx)
			// ZITADEL validates and stores the app request through AuthStore. On
			// success it redirects the browser to /login?authRequestID=...
			d.Provider.ServeHTTP(c.Writer, c.Request)
		})
		r.GET("/login", limit, login(d))
		r.GET("/auth/callback", googleCallback(d))
		r.GET("/authorize/callback", func(c *gin.Context) {
			id := c.Query("id")
			browserValue, _ := c.Cookie(browserCookieName(d, id))
			if _, err := d.AuthStore.AuthRequestForBrowser(c.Request.Context(), id, browserValue); err != nil {
				rejectPage(c, http.StatusBadRequest, "authorization_browser_mismatch", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
				return
			}
			ctx := oidcprovider.WithBrowserBinding(c.Request.Context(), browserValue)
			ctx = oidcprovider.WithAuthRequestHooks(ctx, oidcprovider.AuthRequestHooks{
				CodeSaved: func() {
					http.SetCookie(c.Writer, identityCookie(d, browserCookieName(d, id), "", "/", -1))
				},
			})
			c.Request = c.Request.WithContext(ctx)
			d.Provider.ServeHTTP(c.Writer, c.Request)
		})

		r.GET("/end_session", endSession(d))
		r.POST("/end_session", endSession(d))
		discovery := func(c *gin.Context) {
			ctx := op.ContextWithIssuer(c.Request.Context(), d.Provider.IssuerFromRequest(c.Request))
			metadata := oidcprovider.Discovery(ctx, d.Provider, d.Provider.Storage())
			// HEAD returns the same headers without a body; op.Discover always encodes JSON.
			if c.Request.Method == http.MethodHead {
				c.Header("Content-Type", "application/json")
				c.Status(http.StatusOK)
				return
			}
			op.Discover(c.Writer, metadata)
		}
		// Only public metadata supports cross-origin reads, without credentials.
		reads := []string{http.MethodGet, http.MethodHead}
		publicCORS := gin.WrapF(cors.New(cors.Options{AllowedMethods: reads}).HandlerFunc)
		for path, handler := range map[string]gin.HandlerFunc{
			"/keys":                             gin.WrapH(d.Provider),
			"/.well-known/openid-configuration": discovery,
		} {
			r.Match(reads, path, publicCORS, handler)
			r.OPTIONS(path, publicCORS)
		}
		r.GET("/signed-out", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	}

	return r
}

const (
	sessionCookie      = "identity_session"
	authBrowserCookie  = "identity_auth_browser"
	failureCategoryKey = "failure_category"
)

func browserCookieName(d Deps, requestID string) string {
	name := authBrowserCookie + "_" + requestID
	if strings.HasPrefix(d.Issuer, "https://") {
		return "__Host-" + name
	}
	return name
}

// Count attempts before either handler can write state or redirect the browser.
func signInRateLimit(store *oidcprovider.Store) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := net.ParseIP(c.ClientIP()).String()
		wait := store.SignInRetryAfter(c.Request.Context(), c.FullPath(), ip)
		if wait > 0 {
			c.Header("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
			rejectPage(c, http.StatusTooManyRequests, "sign_in_rate_limited", "Too many sign-in attempts", "Please wait a minute before trying again.")
		}
	}
}

// markFailure records only a fixed category. The middleware emits the event
// after the handler has chosen its response status.
func markFailure(c *gin.Context, category string) {
	c.Set(failureCategoryKey, category)
}

// reject sends a response and leaves a fixed category for failureLogging.
func reject(c *gin.Context, status int, category string) {
	markFailure(c, category)
	c.AbortWithStatus(status)
}

const errorPageHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s — KTH AI Society</title><style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1.25rem;line-height:1.5;color:#111}h1{font-size:1.35rem}</style></head><body><h1>%s</h1><p>%s</p></body></html>`

// rejectPage renders a minimal static HTML error page for browser-facing
// sign-in and logout failures without echoing request values or internal errors.
func rejectPage(c *gin.Context, status int, category, title, message string) {
	markFailure(c, category)
	c.Header("Cache-Control", "no-store")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("X-Content-Type-Options", "nosniff")
	safeTitle := html.EscapeString(title)
	body := fmt.Sprintf(errorPageHTML, safeTitle, safeTitle, html.EscapeString(message))
	c.Data(status, "text/html; charset=utf-8", []byte(body))
	c.Abort()
}

// postOnly rejects unsupported methods and URL queries before any handler
// can merge credentials from the query string with the POST form.
func postOnly(next gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost {
			c.Header("Allow", http.MethodPost)
			c.AbortWithStatus(http.StatusMethodNotAllowed)
			return
		}
		if c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
		next(c)
	}
}

// failureLogging emits one category-only record after a failed sign-in route.
// It also catches OIDC errors returned as redirects instead of HTTP 4xx.
func failureLogging(listener string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		status := c.Writer.Status()
		if status < http.StatusBadRequest && !oidcErrorRedirect(c, status) {
			return
		}
		category, _ := c.Get(failureCategoryKey)
		name, _ := category.(string)
		if name == "" {
			name = providerFailureCategory(c.FullPath())
		}
		if name == "" {
			return
		}
		level := slog.LevelWarn
		if status >= http.StatusInternalServerError {
			level = slog.LevelError
		}
		slog.LogAttrs(c.Request.Context(), level, "sign_in_failed",
			slog.String("category", name),
			slog.String("listener", listener),
			slog.String("route", c.FullPath()),
			slog.Int("status", status),
		)
	}
}

// oidcErrorRedirect detects a provider error in a 3xx Location without logging
// the URL, which may contain codes, state, or other request values.
func oidcErrorRedirect(c *gin.Context, status int) bool {
	if status < http.StatusMultipleChoices || status >= http.StatusBadRequest || providerFailureCategory(c.FullPath()) == "" {
		return false
	}
	redirect, err := url.Parse(c.Writer.Header().Get("Location"))
	if err != nil {
		return false
	}
	if redirect.Query().Has("error") {
		return true
	}
	fragment, err := url.ParseQuery(redirect.Fragment)
	return err == nil && fragment.Has("error")
}

// providerFailureCategory maps library-owned routes to fixed log categories.
func providerFailureCategory(route string) string {
	switch route {
	case "/authorize":
		return "authorization_failed"
	case "/authorize/callback":
		return "authorization_callback_failed"
	case "/oauth/token":
		return "token_exchange_failed"
	case "/v1/access-tokens/revocation":
		return "access_status_failed"
	default:
		return ""
	}
}

// identityCookie applies shared settings to the SSO session and per-request
// sign-in cookies. HTTPS issuers make these cookies Secure.
func identityCookie(d Deps, name, value, path string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: strings.HasPrefix(d.Issuer, "https://"),
		SameSite: http.SameSiteLaxMode,
	}
}

// login resumes the authorization request created by ZITADEL at /authorize.
// It first rejects unknown, expired, or already-completed requests.
// An already valid identity session completes the request and returns to ZITADEL's
// /authorize/callback. Otherwise, it binds a new Google state to this request
// and browser, then redirects the browser to Google for sign-in.
func login(d Deps) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Query("authRequestID")
		browserValue, _ := c.Cookie(browserCookieName(d, id))
		request, err := d.AuthStore.AuthRequestForBrowser(c.Request.Context(), id, browserValue)
		if err != nil || request.Done() {
			rejectPage(c, http.StatusBadRequest, "login_request_invalid", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
			return
		}
		c.Request = c.Request.WithContext(oidcprovider.WithBrowserBinding(c.Request.Context(), browserValue))
		if cookie, err := c.Cookie(sessionCookie); err == nil {
			if userID, authTime, err := d.AuthStore.SessionUser(c.Request.Context(), cookie); err == nil {
				if err := d.AuthStore.CompleteSessionLogin(c.Request.Context(), id, userID, authTime); err != nil {
					rejectPage(c, http.StatusInternalServerError, "session_store_failed", "Sign-in unavailable", "Sign-in is temporarily unavailable. Please try again later.")
					return
				}
				// The browser returns to ZITADEL to finish this app's request.
				c.Redirect(http.StatusFound, d.AuthCallbackURL(c.Request.Context(), id))
				return
			}
		}
		state, err := d.AuthStore.BeginGoogle(c.Request.Context(), id)
		if err != nil {
			rejectPage(c, http.StatusInternalServerError, "google_state_store_failed", "Sign-in unavailable", "Sign-in is temporarily unavailable. Please try again later.")
			return
		}
		c.Redirect(http.StatusFound, d.Google.AuthURL(state))
	}
}

// googleCallback handles Google's redirect to /auth/callback after sign-in.
// It checks the browser-bound state, exchanges Google's code, and verifies the
// returned identity before finding or creating the KTHAIS user. On success it
// completes the pending authorization request, creates an identity session,
// and redirects the browser to ZITADEL's /authorize/callback.
func googleCallback(d Deps) gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Query("error") {
		case "access_denied":
			rejectPage(c, http.StatusBadRequest, "google_consent_declined", "Sign-in cancelled", "You cancelled Google sign-in. Return to the application to try again.")
			return
		case "":
			// Continue with the authorization code below.
		default:
			rejectPage(c, http.StatusBadRequest, "google_callback_invalid", "Sign-in failed", "Google could not complete sign-in. Return to the application to try again.")
			return
		}
		state, code := c.Query("state"), c.Query("code")
		if state == "" || code == "" {
			rejectPage(c, http.StatusBadRequest, "google_callback_invalid", "Sign-in failed", "The sign-in response was incomplete. Return to the application to try again.")
			return
		}
		id, err := d.AuthStore.AuthRequestIDByGoogleState(c.Request.Context(), state)
		if err != nil {
			rejectPage(c, http.StatusBadRequest, "google_state_invalid", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
			return
		}
		browserValue, err := c.Cookie(browserCookieName(d, id))
		if err != nil || browserValue == "" {
			rejectPage(c, http.StatusBadRequest, "google_cookie_missing", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
			return
		}
		if _, err := d.AuthStore.RequestIDForGoogleState(c.Request.Context(), state, browserValue); err != nil {
			rejectPage(c, http.StatusBadRequest, "google_state_mismatch", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
			return
		}
		c.Request = c.Request.WithContext(oidcprovider.WithBrowserBinding(c.Request.Context(), browserValue))
		// This is Google's code; ZITADEL creates the separate app code later.
		identity, err := d.Google.Exchange(c.Request.Context(), code)
		if err != nil {
			rejectPage(c, http.StatusUnauthorized, "google_exchange_failed", "Sign-in failed", "Google sign-in could not be verified. Return to the application to try again.")
			return
		}
		userID, err := d.AuthStore.FindOrCreateGoogleUser(c.Request.Context(), identity.Subject, identity.Email)
		if err != nil {
			if errors.Is(err, oidcprovider.ErrAccountLinkRequired) {
				rejectPage(c, http.StatusForbidden, "account_link_required", "Account already exists", "An account with this email already exists and must be linked before signing in with Google. Contact KTH AI Society support for help.")
				return
			}
			rejectPage(c, http.StatusInternalServerError, "user_store_failed", "Sign-in unavailable", "Sign-in is temporarily unavailable. Please try again later.")
			return
		}
		id, authTime, err := d.AuthStore.CompleteGoogle(c.Request.Context(), state, userID)
		if err != nil {
			rejectPage(c, http.StatusBadRequest, "google_state_complete_failed", "Sign-in expired", "This sign-in session is no longer valid. Return to the application to try again.")
			return
		}
		value, err := d.AuthStore.CreateSession(c.Request.Context(), userID, authTime)
		if err != nil {
			rejectPage(c, http.StatusInternalServerError, "session_store_failed", "Sign-in unavailable", "Sign-in is temporarily unavailable. Please try again later.")
			return
		}
		http.SetCookie(c.Writer, identityCookie(d, sessionCookie, value, "/", int(oidcprovider.SessionLifetime.Seconds())))
		c.Redirect(http.StatusFound, d.AuthCallbackURL(c.Request.Context(), id))
	}
}

// endSession uses ZITADEL to parse and validate the app's logout request. Only
// a matching, live browser session may authorize the database changes.
func endSession(d Deps) gin.HandlerFunc {
	return func(c *gin.Context) {
		// A cross-site navigation can carry our Lax session cookie on a GET.
		// Browsers set this header; fail closed when its provenance is unknown.
		switch c.GetHeader("Sec-Fetch-Site") {
		case "same-origin", "same-site", "none":
		default:
			rejectPage(c, http.StatusForbidden, "logout_cross_site", "Sign-out blocked", "This sign-out request could not be verified. Return to the application to sign out.")
			return
		}
		request, err := op.ParseEndSessionRequest(c.Request, d.Provider.Decoder())
		if err != nil {
			rejectPage(c, http.StatusBadRequest, "logout_parse_invalid", "Sign-out failed", "The sign-out request is invalid.")
			return
		}
		if request.IdTokenHint == "" {
			rejectPage(c, http.StatusBadRequest, "logout_hint_missing", "Sign-out failed", "The sign-out request is invalid.")
			return
		}
		// The provider normally installs this context value in ServeHTTP. We
		// validate here before deleting anything, so supply its configured issuer.
		validated, err := op.ValidateEndSessionRequest(op.ContextWithIssuer(c.Request.Context(), d.Issuer), request, d.Provider)
		if err != nil {
			rejectPage(c, http.StatusBadRequest, "logout_request_invalid", "Sign-out failed", "The sign-out request is invalid.")
			return
		}
		if validated.UserID == "" || validated.ClientID == "" {
			rejectPage(c, http.StatusBadRequest, "logout_context_invalid", "Sign-out failed", "The sign-out request is invalid.")
			return
		}
		value, _ := c.Cookie(sessionCookie)
		if value != "" {
			err := d.AuthStore.TerminateBrowserSession(c.Request.Context(), value, validated.UserID, validated.ClientID)
			switch {
			case err == nil, errors.Is(err, oidcprovider.ErrLogoutSessionMissing):
				// A valid request can finish after the identity cookie expires.
			case errors.Is(err, oidcprovider.ErrLogoutSessionMismatch):
				rejectPage(c, http.StatusBadRequest, "logout_session_invalid", "Sign-out failed", "This sign-out request does not match your current session.")
				return
			default:
				rejectPage(c, http.StatusInternalServerError, "logout_store_failed", "Sign-out unavailable", "Sign-out is temporarily unavailable. Please try again later.")
				return
			}
		}
		clearLogoutCookies(c, d)
		c.Redirect(http.StatusFound, validated.RedirectURI)
	}
}

// clearLogoutCookies ends this browser's identity session and pending sign-ins
// only after the logout request has passed validation.
func clearLogoutCookies(c *gin.Context, d Deps) {
	http.SetCookie(c.Writer, identityCookie(d, sessionCookie, "", "/", -1))
	// Clear every pending sign-in from this browser, including other tabs.
	// Request IDs are UUIDs, so only clear names we could have issued.
	prefix := browserCookieName(d, "")
	for _, cookie := range c.Request.Cookies() {
		id, ok := strings.CutPrefix(cookie.Name, prefix)
		if !ok {
			continue
		}
		parsed, err := uuid.Parse(id)
		if err == nil && parsed.String() == id {
			http.SetCookie(c.Writer, identityCookie(d, cookie.Name, "", "/", -1))
		}
	}
}

// NewInternalRouter serves other KTHAIS services on the internal network only.
// All /v1 responses are private, including authentication errors.
func NewInternalRouter(d Deps) *gin.Engine {
	r := gin.New()
	r.Use(failureLogging("internal"), safeRecovery())

	r.GET("/health", health(d.PingDB))

	// App backends use OIDC authentication on these routes (ADR 0011).
	if d.Provider != nil {
		r.Any("/oauth/token", withTokenCachePolicy(postOnly(tokenEndpoint(d.Provider))))
		r.Any("/revoke", postOnly(gin.WrapH(d.Provider)))
		r.Any("/userinfo", gin.WrapH(d.Provider))
	}

	// Every route attached to v1 is protected by the requireServiceSecret middleware.
	v1 := r.Group("/v1", tokenCacheHeaders, requireServiceSecret(d.ServiceSecret))
	v1.Any("/access-tokens/revocation", postOnly(accessTokenStatus(d.AuthStore)))

	return r
}

// safeRecovery returns 500 and records only the panic category; the panic value
// and stack are discarded because they can contain credentials or user data.
func safeRecovery() gin.HandlerFunc {
	return gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, _ any) {
		markFailure(c, "panic_recovered")
		c.AbortWithStatus(http.StatusInternalServerError)
	})
}

// requireServiceSecret middleware. Rejects any request without the exact shared secret. An empty configured secret
// rejects everything: it never means "no secret required".
func requireServiceSecret(secret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		provided := c.GetHeader("X-Service-Secret")
		if secret == "" || provided == "" ||
			subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}

// health reports whether the listener can reach Postgres; both listeners use it.
func health(pingDB func(ctx context.Context) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := pingDB(c.Request.Context()); err != nil {
			_ = c.Error(err)
			c.JSON(http.StatusServiceUnavailable, gin.H{"service": "identity-service", "status": "unhealthy"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"service": "identity-service", "status": "healthy"})
	}
}
