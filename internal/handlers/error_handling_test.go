package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func requireErrorPageHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Contains(t, w.Header().Get("Content-Type"), "text/html")
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Contains(t, w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")
	require.Equal(t, "no-referrer", w.Header().Get("Referrer-Policy"))
	require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
}

func TestBrowserErrorPages(t *testing.T) {
	t.Run("Google consent declined", func(t *testing.T) {
		logs := captureSafeLogs(t)
		p := newPrototype(t)
		state, cookie, _ := p.beginGoogle(t)
		logs.Reset()
		w := p.request(http.MethodGet, "/auth/callback?error=access_denied&state="+url.QueryEscape(state), nil, cookie, "", "")
		require.Equal(t, http.StatusBadRequest, w.Code)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Sign-in cancelled")
		require.Contains(t, w.Body.String(), "You can close this tab")
		require.NotContains(t, w.Body.String(), "mailto:")
		require.NotContains(t, w.Body.String(), state)
		requireFailureCategory(t, logs, "google_consent_declined", state)
		require.Empty(t, w.Result().Cookies())
		var sessions int64
		require.NoError(t, p.db.Table("oidc_sessions").Count(&sessions).Error)
		require.Zero(t, sessions)
	})

	t.Run("Google error takes precedence over a code", func(t *testing.T) {
		p := newPrototype(t)
		state, cookie, _ := p.beginGoogle(t)
		w := p.request(http.MethodGet, "/auth/callback?error=org_internal&code=valid&state="+url.QueryEscape(state), nil, cookie, "", "")
		require.Equal(t, http.StatusBadRequest, w.Code)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Google could not complete sign-in")
		require.NotContains(t, w.Body.String(), "org_internal")
		require.Zero(t, p.google.calls)
	})

	t.Run("email linked to a different Google account", func(t *testing.T) {
		logs := captureSafeLogs(t)
		p := newPrototype(t)
		require.NoError(t, p.db.Exec("INSERT INTO users (id, email, google_sub) VALUES (?, ?, 'original-google-sub')", "00000000-0000-0000-0000-000000000001", "person@example.com").Error)
		state, cookie, _ := p.beginGoogle(t)
		logs.Reset()
		w := p.request(http.MethodGet, "/auth/callback?state="+url.QueryEscape(state)+"&code=valid", nil, cookie, "", "")
		require.Equal(t, http.StatusForbidden, w.Code)
		var sessions int64
		require.NoError(t, p.db.Table("oidc_sessions").Count(&sessions).Error)
		require.Zero(t, sessions)
		var subject string
		require.NoError(t, p.db.Raw("SELECT google_sub FROM users WHERE email = ?", "person@example.com").Scan(&subject).Error)
		require.Equal(t, "original-google-sub", subject)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Account already exists")
		require.Contains(t, w.Body.String(), `href="mailto:contact@kthais.com"`)
		require.Regexp(t, `>\s*contact@kthais\.com\s*</a>`, w.Body.String())
		require.NotContains(t, w.Body.String(), "person@example.com")
		require.NotContains(t, w.Body.String(), state)
		requireFailureCategory(t, logs, "account_link_required", "person@example.com", state)
	})

	t.Run("invalid login request", func(t *testing.T) {
		p := newPrototype(t)
		w := p.request(http.MethodGet, "/login?authRequestID=bad-sentinel", nil, nil, "", "")
		require.Equal(t, http.StatusBadRequest, w.Code)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Sign-in expired")
		require.NotContains(t, w.Body.String(), "bad-sentinel")
	})

	t.Run("invalid callback has no matching browser binding", func(t *testing.T) {
		p := newPrototype(t)
		w := p.request(http.MethodGet, "/authorize/callback?id=%00", nil, nil, "", "")
		require.Equal(t, http.StatusBadRequest, w.Code)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Sign-in expired")
	})
}

func TestDatabaseErrorsAreNotExposed(t *testing.T) {
	t.Run("provider authorize callback with null byte", func(t *testing.T) {
		p := newPrototype(t)
		binding, err := oidcprovider.NewBrowserBinding()
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/authorize/callback?id=%00", nil)
		req = req.WithContext(oidcprovider.WithBrowserBinding(req.Context(), binding))
		w := httptest.NewRecorder()
		p.provider.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.Contains(t, w.Body.String(), "invalid_request")
		require.Contains(t, w.Body.String(), "invalid authorization request")
		for _, leaked := range []string{"SQLSTATE", "UTF8", "oidc_auth_requests", "invalid byte"} {
			require.NotContains(t, w.Body.String(), leaked)
		}
	})

	t.Run("provider authorize callback storage failure", func(t *testing.T) {
		p := newPrototype(t)
		binding, err := oidcprovider.NewBrowserBinding()
		require.NoError(t, err)
		require.NoError(t, p.db.Exec("ALTER TABLE oidc_auth_requests RENAME TO oidc_auth_requests_unavailable").Error)
		req := httptest.NewRequest(http.MethodGet, "/authorize/callback?id="+uuid.NewString(), nil)
		req = req.WithContext(oidcprovider.WithBrowserBinding(req.Context(), binding))
		w := httptest.NewRecorder()
		p.provider.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.Contains(t, w.Body.String(), "server_error")
		require.Contains(t, w.Body.String(), "unable to load authorization request")
		for _, leaked := range []string{"SQLSTATE", "oidc_auth_requests", "relation"} {
			require.NotContains(t, w.Body.String(), leaked)
		}
	})

	t.Run("authorize storage failure", func(t *testing.T) {
		p := newPrototype(t)
		require.NoError(t, p.db.Exec("ALTER TABLE oidc_auth_requests RENAME TO oidc_auth_requests_unavailable").Error)
		q, _ := authorizationQuery()
		w := p.request(http.MethodGet, "/authorize?"+q.Encode(), nil, nil, "", "")
		requireAuthorizationFailure(t, w, "unable to store authorization request")
	})

	t.Run("authorization code write fails after login", func(t *testing.T) {
		p := newPrototype(t)
		state, cookie, _ := p.beginGoogle(t)
		callback := p.request(http.MethodGet, "/auth/callback?state="+url.QueryEscape(state)+"&code=valid", nil, cookie, "", "")
		require.Equal(t, http.StatusFound, callback.Code)
		// Keep both callback reads working and fail only the code write.
		require.NoError(t, p.db.Exec("ALTER TABLE oidc_auth_requests ADD CONSTRAINT code_write_sentinel CHECK (code_hash IS NULL)").Error)
		w := p.request(http.MethodGet, pathFromLocation(t, callback), nil, cookie, "", "")
		requireAuthorizationFailure(t, w, "unable to issue authorization code")
	})
}

func requireAuthorizationFailure(t *testing.T, w *httptest.ResponseRecorder, description string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code)
	require.Empty(t, w.Result().Cookies())
	location, err := w.Result().Location()
	require.NoError(t, err)
	require.Equal(t, appCallback, location.Scheme+"://"+location.Host+location.Path)
	q := location.Query()
	require.Equal(t, "app-state", q.Get("state"))
	require.Equal(t, "server_error", q.Get("error"))
	require.Equal(t, description, q.Get("error_description"))
	require.False(t, q.Has("code"))
	for _, leaked := range []string{"SQLSTATE", "oidc_auth_requests", "code_write_sentinel"} {
		require.NotContains(t, w.Body.String()+location.String(), leaked)
	}
}

func TestUnauthenticatedRefreshDoesNotReturn500(t *testing.T) {
	p := newPrototype(t)
	_, tokens := p.issueLogoutTokens(t)
	for _, tc := range []struct {
		name, clientID, secret, assertionType string
	}{
		{name: "missing credentials"},
		{name: "unknown client", clientID: "unknown", secret: "secret"},
		{name: "unsupported JWT authentication", assertionType: oidc.ClientAssertionTypeJWTAssertion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}}
			if tc.assertionType != "" {
				form.Set("client_assertion_type", tc.assertionType)
			}
			w := p.request(http.MethodPost, "/oauth/token", form, nil, tc.clientID, tc.secret)
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
			requireTokenCacheHeaders(t, w)
			require.JSONEq(t, `{"error":"invalid_client"}`, w.Body.String())
		})
	}

	// The legitimate app can still refresh its token afterward.
	require.Equal(t, http.StatusOK, p.refresh(tokens.RefreshToken, "app", "secret").Code)
}

func TestRevocationIgnoresIncorrectAccessTokenHint(t *testing.T) {
	p := newPrototype(t)
	_, tokens := p.issueLogoutTokens(t)
	require.NotEmpty(t, tokens.RefreshToken)

	// The legacy fallback accepted every opaque refresh token as ciphertext.
	// Check rejection directly, independent of the random plaintext it produced.
	_, err := p.provider.Crypto().Decrypt(tokens.RefreshToken)
	require.Error(t, err)

	form := url.Values{"token": {tokens.RefreshToken}, "token_type_hint": {"access_token"}}
	w := p.request(http.MethodPost, "/revoke", form, nil, "app", "secret")
	require.Equal(t, http.StatusOK, w.Code)
	refresh := p.refresh(tokens.RefreshToken, "app", "secret")
	require.Equal(t, http.StatusBadRequest, refresh.Code)
	require.JSONEq(t, `{"error":"invalid_grant"}`, refresh.Body.String())
}
