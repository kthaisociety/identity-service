package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kthaisociety/identity-service/internal/config"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/stretchr/testify/require"
)

type countingProvider struct {
	oidcProvider
	calls int
}

func (c *countingProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.calls++
	c.oidcProvider.ServeHTTP(w, r)
}

func padValue(prefix string, size int, fill string) string {
	return prefix + strings.Repeat(fill, size-len(prefix))
}

func exactSizeValidScope() string {
	// "openid openid openid" (20 bytes) + 82 * " email" (492 bytes) = 512 bytes.
	const prefix = "openid openid openid"
	return prefix + strings.Repeat(" email", (oidcprovider.MaxAuthorizeScopeBytes-len(prefix))/len(" email"))
}

func assertAuthorizeRejected(t *testing.T, p *prototype, w *httptest.ResponseRecorder, logs *bytes.Buffer, status int, category string, sentinels ...string) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	if status == http.StatusFound {
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		require.Equal(t, appCallback, location.Scheme+"://"+location.Host+location.Path)
		require.Equal(t, "invalid_request", location.Query().Get("error"))
		require.Equal(t, "app-state", location.Query().Get("state"))
	} else {
		require.Empty(t, w.Header().Get("Location"))
	}
	for _, cookie := range w.Result().Cookies() {
		require.False(t, strings.HasPrefix(cookie.Name, authBrowserCookie+"_"), "rejected /authorize set a browser cookie")
	}
	var count int64
	require.NoError(t, p.db.Raw("SELECT count(*) FROM oidc_auth_requests").Scan(&count).Error)
	require.Zero(t, count, "rejected /authorize stored a row")
	for _, s := range sentinels {
		require.NotContains(t, w.Body.String(), s, "response body leaked submitted value")
		require.NotContains(t, w.Header().Get("Location"), s, "Location leaked submitted value")
	}
	requireFailureCategory(t, logs, category, sentinels...)
}

func TestAuthorizeAcceptsExactParameterBoundaries(t *testing.T) {
	maxClientID := padValue("client-", oidcprovider.MaxAuthorizeClientIDBytes, "c")
	maxRedirectURI := padValue("http://127.0.0.1:8012/callback/", oidcprovider.MaxAuthorizeRedirectURIBytes, "r")
	maxState := strings.Repeat("s", oidcprovider.MaxAuthorizeStateBytes)
	maxNonce := strings.Repeat("n", oidcprovider.MaxAuthorizeNonceBytes)
	maxScope := exactSizeValidScope()
	maxChallenge := strings.Repeat("k", oidcprovider.MaxAuthorizeCodeChallengeBytes)

	t.Run("all parameters at exact maximums", func(t *testing.T) {
		p := newPrototypeWithClients(t, "http://127.0.0.1:8010", "", []config.Client{
			{ID: maxClientID, Secret: "secret", RedirectURIs: []string{maxRedirectURI}},
		})
		raw := url.Values{
			"response_type": {"code"}, "client_id": {maxClientID}, "redirect_uri": {maxRedirectURI},
			"scope": {maxScope}, "state": {maxState}, "nonce": {maxNonce},
			"code_challenge": {maxChallenge}, "code_challenge_method": {"S256"},
		}.Encode()
		require.LessOrEqual(t, len(raw), oidcprovider.MaxAuthorizeRawQueryBytes)

		w := p.requestWithBrowser(http.MethodGet, "/authorize?"+raw, nil, nil, nil, "", "")
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		require.True(t, strings.HasPrefix(pathFromLocation(t, w), "/login?authRequestID="))
		var count int64
		require.NoError(t, p.db.Raw("SELECT count(*) FROM oidc_auth_requests").Scan(&count).Error)
		require.EqualValues(t, 1, count)
	})

	t.Run("exact 8 KiB raw query and encoded boundaries", func(t *testing.T) {
		baseQuery, _ := authorizationQuery()
		rawPrefix := baseQuery.Encode() + "&pad="
		cases := []struct {
			name string
			raw  string
		}{
			{"8 KiB raw query", rawPrefix + strings.Repeat("p", oidcprovider.MaxAuthorizeRawQueryBytes-len(rawPrefix))},
			{"percent-encoded ASCII nonce", baseQuery.Encode() + "&nonce=" + strings.Repeat("%41", oidcprovider.MaxAuthorizeNonceBytes)},
			{"UTF-8 multi-byte nonce", baseQuery.Encode() + "&nonce=" + strings.Repeat("%C3%A9", oidcprovider.MaxAuthorizeNonceBytes/2)},
		}
		stateQuery, _ := authorizationQuery()
		stateQuery.Del("state")
		cases = append(cases, struct{ name, raw string }{
			"percent-encoded state", stateQuery.Encode() + "&state=" + strings.Repeat("%25", oidcprovider.MaxAuthorizeStateBytes),
		})

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				require.LessOrEqual(t, len(tc.raw), oidcprovider.MaxAuthorizeRawQueryBytes)
				p := newPrototype(t)
				w := p.requestWithBrowser(http.MethodGet, "/authorize?"+tc.raw, nil, nil, nil, "", "")
				require.Equal(t, http.StatusFound, w.Code, w.Body.String())
				require.True(t, strings.HasPrefix(pathFromLocation(t, w), "/login?authRequestID="))
			})
		}
	})

	t.Run("full sign-in flow preserves boundary state and nonce", func(t *testing.T) {
		p := newPrototype(t)
		query, verifier := authorizationQuery()
		query.Set("state", maxState)
		query.Set("nonce", maxNonce)
		appURL := p.signInWithQuery(t, query)
		require.Equal(t, maxState, appURL.Query().Get("state"))

		tokens := p.exchange(appURL.Query().Get("code"), verifier, "app", "secret", appCallback)
		require.Equal(t, http.StatusOK, tokens.Code, tokens.Body.String())
		var body struct {
			IDToken string `json:"id_token"`
		}
		require.NoError(t, json.Unmarshal(tokens.Body.Bytes(), &body))
		parsed, err := jwt.ParseSigned(body.IDToken, []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)
		var claims struct {
			Nonce string `json:"nonce"`
		}
		require.NoError(t, parsed.Claims(&p.signingKey.PublicKey, &claims))
		require.Equal(t, maxNonce, claims.Nonce)
	})
}

func TestAuthorizeRejectsOversizedRawQueryBeforeProvider(t *testing.T) {
	query, _ := authorizationQuery()
	query.Set("state", "raw-query-sentinel")
	padPrefix := query.Encode() + "&pad="
	exactOver := padPrefix + strings.Repeat("p", oidcprovider.MaxAuthorizeRawQueryBytes+1-len(padPrefix))

	stateAttackQuery, _ := authorizationQuery()
	stateAttackQuery.Del("state")
	stateAttack := stateAttackQuery.Encode() + "&state=" + padValue("raw-query-sentinel-", 900*1024, "s")

	for _, tc := range []struct {
		name, raw string
	}{
		{"8 KiB + 1 byte", exactOver},
		{"900 KiB state", stateAttack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Greater(t, len(tc.raw), oidcprovider.MaxAuthorizeRawQueryBytes)
			logs := captureSafeLogs(t)
			p := newPrototype(t)
			spy := &countingProvider{oidcProvider: p.provider}
			router := NewPublicRouter(Deps{Provider: spy, Issuer: p.issuer, AuthStore: p.provider.Storage().(*oidcprovider.Store)})

			logs.Reset()
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+tc.raw, nil))
			require.Zero(t, spy.calls, "provider must not process oversized raw queries")
			require.Empty(t, w.Body.String())
			assertAuthorizeRejected(t, p, w, logs, http.StatusRequestURITooLong, "authorization_query_too_long", "raw-query-sentinel")
		})
	}
}

func TestAuthorizeRejectsOversizedEncodedDuplicateAndMixedCaseParameters(t *testing.T) {
	overClientID := padValue("client-sentinel-", oidcprovider.MaxAuthorizeClientIDBytes+1, "c")
	overRedirectURI := padValue("http://127.0.0.1:8012/callback/", oidcprovider.MaxAuthorizeRedirectURIBytes+1, "r")
	overState := padValue("state-sentinel-", oidcprovider.MaxAuthorizeStateBytes+1, "s")
	overNonce := padValue("nonce-sentinel-", oidcprovider.MaxAuthorizeNonceBytes+1, "n")
	overValidScope := exactSizeValidScope() + " email"
	overUnknownScope := padValue("openid scope-sentinel-", oidcprovider.MaxAuthorizeScopeBytes+1, "u")
	overSpaceScope := padValue("openid", oidcprovider.MaxAuthorizeScopeBytes+1, " ")
	overChallenge := padValue("challenge-sentinel-", oidcprovider.MaxAuthorizeCodeChallengeBytes+1, "k")

	clients := []config.Client{
		{ID: "app", Secret: "secret", RedirectURIs: []string{appCallback}},
		{ID: overClientID, Secret: "secret", RedirectURIs: []string{appCallback}},
		{ID: "long-redirect-app", Secret: "secret", RedirectURIs: []string{overRedirectURI}},
	}

	build := func(mutate func(url.Values), prependRaw, appendRaw string) string {
		q, _ := authorizationQuery()
		if mutate != nil {
			mutate(q)
		}
		raw := q.Encode()
		if prependRaw != "" {
			raw = prependRaw + "&" + raw
		}
		if appendRaw != "" {
			raw = raw + "&" + appendRaw
		}
		return raw
	}

	for _, tc := range []struct {
		name      string
		raw       string
		status    int
		category  string
		sentinels []string
	}{
		// Individual parameter limits (including registered oversized client/redirect and ZITADEL-stripped scopes).
		{"oversized state", build(func(q url.Values) { q.Set("state", overState) }, "", ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"oversized state with invalid response_type", build(func(q url.Values) { q.Set("state", overState); q.Set("response_type", "token") }, "", ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"oversized registered client_id", build(func(q url.Values) { q.Set("client_id", overClientID) }, "", ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{"client-sentinel"}},
		{"oversized registered redirect_uri", build(func(q url.Values) { q.Set("client_id", "long-redirect-app"); q.Set("redirect_uri", overRedirectURI) }, "", ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{overRedirectURI}},
		{"oversized nonce", build(func(q url.Values) { q.Set("nonce", overNonce) }, "", ""), http.StatusFound, "authorization_parameter_too_long", []string{"nonce-sentinel"}},
		{"oversized valid scope", build(func(q url.Values) { q.Set("scope", overValidScope) }, "", ""), http.StatusFound, "authorization_parameter_too_long", []string{overValidScope}},
		{"oversized unknown scope stripped by ZITADEL", build(func(q url.Values) { q.Set("scope", overUnknownScope) }, "", ""), http.StatusFound, "authorization_parameter_too_long", []string{"scope-sentinel"}},
		{"oversized space-padded scope", build(func(q url.Values) { q.Set("scope", overSpaceScope) }, "", ""), http.StatusFound, "authorization_parameter_too_long", []string{overSpaceScope}},
		{"oversized code_challenge", build(func(q url.Values) { q.Set("code_challenge", overChallenge) }, "", ""), http.StatusFound, "authorization_parameter_too_long", []string{"challenge-sentinel"}},
		{"oversized nonce with unregistered redirect_uri", build(func(q url.Values) { q.Set("redirect_uri", "http://127.0.0.1:8012/unregistered"); q.Set("nonce", overNonce) }, "", ""), http.StatusBadRequest, "authorization_failed", []string{"nonce-sentinel", "unregistered"}},

		// URL encoding and malformed escapes.
		{"percent-encoded ASCII nonce", build(nil, "", "nonce="+strings.Repeat("%41", oidcprovider.MaxAuthorizeNonceBytes+1)), http.StatusFound, "authorization_parameter_too_long", nil},
		{"UTF-8 multi-byte nonce", build(nil, "", "nonce="+strings.Repeat("%C3%A9", oidcprovider.MaxAuthorizeNonceBytes/2+1)), http.StatusFound, "authorization_parameter_too_long", nil},
		{"percent-encoded state", build(func(q url.Values) { q.Del("state") }, "", "state="+strings.Repeat("%25", oidcprovider.MaxAuthorizeStateBytes+1)), http.StatusBadRequest, "authorization_parameter_too_long", nil},
		{"percent-encoded state key", build(func(q url.Values) { q.Del("state") }, "", "%73tate="+overState), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"malformed percent escape", build(func(q url.Values) { q.Del("state") }, "", "state=%ZZ"), http.StatusBadRequest, "authorization_query_invalid", []string{"%ZZ"}},

		// Duplicate parameters (oversized first then valid last, and valid first then oversized last).
		{"duplicate state oversized first", build(nil, "state="+overState, ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"duplicate state oversized last", build(nil, "", "state="+overState), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"duplicate nonce oversized first", build(func(q url.Values) { q.Set("nonce", "short") }, "nonce="+overNonce, ""), http.StatusFound, "authorization_parameter_too_long", []string{"nonce-sentinel"}},
		{"duplicate scope oversized first", build(nil, "scope="+url.QueryEscape(overUnknownScope), ""), http.StatusFound, "authorization_parameter_too_long", []string{"scope-sentinel"}},
		{"duplicate code_challenge oversized first", build(nil, "code_challenge="+overChallenge, ""), http.StatusFound, "authorization_parameter_too_long", []string{"challenge-sentinel"}},
		{"duplicate client_id oversized first", build(nil, "client_id="+overClientID, ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{"client-sentinel"}},
		{"duplicate redirect_uri oversized first", build(nil, "redirect_uri="+url.QueryEscape(overRedirectURI), ""), http.StatusBadRequest, "authorization_parameter_too_long", []string{overRedirectURI}},

		// Mixed-case and Unicode case-folded parameter names (matching zitadel/schema EqualFold).
		{"mixed-case STATE alone", build(func(q url.Values) { q.Del("state") }, "", "STATE="+overState), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"mixed-case STATE paired with lowercase", build(nil, "", "STATE="+overState), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"mixed-case NoNcE paired with lowercase", build(func(q url.Values) { q.Set("nonce", "short") }, "", "NoNcE="+overNonce), http.StatusFound, "authorization_parameter_too_long", []string{"nonce-sentinel"}},
		{"mixed-case SCOPE paired with lowercase", build(nil, "", "SCOPE="+url.QueryEscape(overUnknownScope)), http.StatusFound, "authorization_parameter_too_long", []string{"scope-sentinel"}},
		{"mixed-case CODE_CHALLENGE paired with lowercase", build(nil, "", "CODE_CHALLENGE="+overChallenge), http.StatusFound, "authorization_parameter_too_long", []string{"challenge-sentinel"}},
		{"mixed-case CLIENT_ID paired with lowercase", build(nil, "", "CLIENT_ID="+overClientID), http.StatusBadRequest, "authorization_parameter_too_long", []string{"client-sentinel"}},
		{"mixed-case REDIRECT_URI paired with lowercase", build(nil, "", "REDIRECT_URI="+url.QueryEscape(overRedirectURI)), http.StatusBadRequest, "authorization_parameter_too_long", []string{overRedirectURI}},
		{"Unicode case-folded state key", build(func(q url.Values) { q.Del("state") }, "", "%C5%BFtate="+overState), http.StatusBadRequest, "authorization_parameter_too_long", []string{"state-sentinel"}},
		{"Unicode case-folded scope key", build(nil, "", "%C5%BFcope="+url.QueryEscape(overUnknownScope)), http.StatusFound, "authorization_parameter_too_long", []string{"scope-sentinel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.LessOrEqual(t, len(tc.raw), oidcprovider.MaxAuthorizeRawQueryBytes)
			logs := captureSafeLogs(t)
			p := newPrototypeWithClients(t, "http://127.0.0.1:8010", "", clients)
			logs.Reset()
			w := p.requestWithBrowser(http.MethodGet, "/authorize?"+tc.raw, nil, nil, nil, "", "")
			assertAuthorizeRejected(t, p, w, logs, tc.status, tc.category, tc.sentinels...)
		})
	}
}
