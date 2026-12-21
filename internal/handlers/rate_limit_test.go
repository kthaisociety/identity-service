package handlers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/stretchr/testify/require"
)

func TestPublicSignInLimits(t *testing.T) {
	p := newPrototype(t)
	logs := captureSafeLogs(t)
	store := p.provider.Storage().(*oidcprovider.Store)
	const ip = "192.0.2.1"
	for _, path := range []string{"/authorize", "/login"} {
		for range 59 {
			require.Zero(t, store.SignInRetryAfter(t.Context(), path, ip))
		}
	}
	query, _ := authorizationQuery()
	login := p.authorizeWithQuery(t, query)
	require.Equal(t, http.StatusFound, p.request(http.MethodGet, login, nil, nil, "", "").Code)
	authorize := "/authorize?" + query.Encode()
	for _, path := range []string{authorize, login} {
		logs.Reset()
		w := p.request(http.MethodGet, path, nil, nil, "", "")
		require.Equal(t, http.StatusTooManyRequests, w.Code)
		requireErrorPageHeaders(t, w)
		require.Contains(t, w.Body.String(), "Too many sign-in attempts")
		seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
		require.NoError(t, err)
		require.GreaterOrEqual(t, seconds, 1)
		require.LessOrEqual(t, seconds, 60)
		require.Empty(t, w.Header().Get("Location"))
		require.Empty(t, w.Result().Cookies())
		requireFailureCategory(t, logs, "sign_in_rate_limited", ip, "app-state")
	}
	var rows int64
	require.NoError(t, p.db.Table("oidc_auth_requests").Count(&rows).Error)
	require.EqualValues(t, 1, rows)
	require.Equal(t, http.StatusOK, get(p.router, "/health", "").Code)

	// Only the trusted peer can supply the client IP. Its rightmost untrusted
	// hop wins, even if a visitor supplied a different address farther left.
	const proxy = "192.0.2.10"
	router := NewPublicRouter(Deps{Provider: p.provider, AuthStore: store, TrustedProxies: []string{proxy}})
	request := func(peer, forwarded string) int {
		r := httptest.NewRequest(http.MethodGet, authorize, nil)
		r.RemoteAddr = peer + ":1234"
		r.Header.Set("X-Forwarded-For", forwarded)
		r.Header.Set("X-Real-IP", "192.0.2.3")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, 429, request(ip, "192.0.2.2"))
	require.Equal(t, 429, request(proxy, "192.0.2.2, "+ip))
	require.Equal(t, 429, request(proxy, "::ffff:"+ip))
	// Without a usable forwarded address, count against the proxy itself.
	// X-Real-IP must not provide a second way to choose the client address.
	for range 60 {
		require.Zero(t, store.SignInRetryAfter(t.Context(), "/authorize", proxy))
	}
	require.Equal(t, 429, request(proxy, ""))
	require.Equal(t, 429, request(proxy, "192.0.2.2, invalid"))
	require.Equal(t, 302, request(proxy, "192.0.2.2"))
}
