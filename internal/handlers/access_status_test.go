package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/stretchr/testify/require"
)

const statusRoute = "/v1/access-tokens/revocation"

func (p *prototype) internalRouter() http.Handler {
	return NewInternalRouter(Deps{ServiceSecret: "internal-secret", AuthStore: p.provider.Storage().(*oidcprovider.Store)})
}

func checkStatus(router http.Handler, service, id, secret, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, statusRoute, strings.NewReader(body))
	r.Header.Set("X-Service-Secret", service)
	if id != "" {
		r.SetBasicAuth(id, secret)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func tokenBody(jti string) string { return `{"jti":"` + jti + `"}` }

// Model one backend session against the real status endpoint. The app owns
// the 30-second deadline and session, never identity or a browser cookie.
func TestAppSessionStatusContract(t *testing.T) {
	p := newPrototype(t)
	internal := p.internalRouter()
	code, _, v := p.signIn(t)
	exchange := func() *httptest.ResponseRecorder { return p.exchange(code, v, "app", "secret", appCallback) }
	session, _ := accessID(t, p, exchange())
	now := time.Now()
	var validUntil time.Time
	allowed := func() bool {
		if session == "" {
			return false
		}
		if now.Before(validUntil) {
			return true
		}
		w := checkStatus(internal, "internal-secret", "app", "secret", tokenBody(session))
		if w.Code == 503 {
			return false
		}
		require.Equal(t, 200, w.Code)
		var status struct{ Revoked *bool }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &status))
		require.NotNil(t, status.Revoked)
		if *status.Revoked {
			session = ""
			return false
		}
		validUntil = now.Add(30 * time.Second)
		return true
	}
	require.True(t, allowed())
	require.NoError(t, p.db.Exec("ALTER TABLE oidc_access_tokens RENAME TO unavailable").Error)
	now = now.Add(29 * time.Second)
	require.True(t, allowed())
	now = now.Add(time.Second)
	require.False(t, allowed())
	require.NotEmpty(t, session)
	require.NoError(t, p.db.Exec("ALTER TABLE unavailable RENAME TO oidc_access_tokens").Error)
	require.True(t, allowed())
	require.Equal(t, 400, exchange().Code)
	now = now.Add(30 * time.Second)
	require.False(t, allowed())
	require.Empty(t, session)
}

func accessID(t *testing.T, p *prototype, w *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	require.Equal(t, 200, w.Code)
	var tokens struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tokens))
	parsed, err := jwt.ParseSigned(tokens.Access, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	var claims jwt.Claims
	require.NoError(t, parsed.Claims(&p.signingKey.PublicKey, &claims))
	require.NoError(t, uuid.Validate(claims.ID))
	return claims.ID, tokens.Refresh
}

func TestAccessStatus(t *testing.T) {
	logs := captureSafeLogs(t)
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	response := p.exchange(code, v, "app", "secret", appCallback)
	id, refresh := accessID(t, p, response)
	body := tokenBody(id)
	require.Equal(t, 404, checkStatus(p.router, "internal-secret", "app", "secret", body).Code)
	internal := p.internalRouter()
	for _, method := range []string{"GET", "HEAD", "PUT", "DELETE", "OPTIONS"} {
		r := httptest.NewRequest(method, statusRoute, nil)
		r.Header.Set("X-Service-Secret", "internal-secret")
		w := httptest.NewRecorder()
		internal.ServeHTTP(w, r)
		checkPOSTOnly(t, w)
		requireTokenCacheHeaders(t, w)
	}
	for _, query := range []string{"?", "?jti=" + id} {
		r := httptest.NewRequest(http.MethodPost, statusRoute+query, strings.NewReader(body))
		r.Header.Set("X-Service-Secret", "internal-secret")
		r.SetBasicAuth("app", "secret")
		w := httptest.NewRecorder()
		internal.ServeHTTP(w, r)
		require.Equal(t, 400, w.Code)
		require.JSONEq(t, `{"error":"invalid_request"}`, w.Body.String())
		requireTokenCacheHeaders(t, w)
	}
	for _, tc := range []struct {
		service, client, secret, body string
		status                        int
	}{
		{"", "app", "secret", body, 401},
		{"bad", "app", "secret", body, 401},
		{"internal-secret", "", "", body, 401},
		{"internal-secret", "app", "private-credential", body, 401},
		{"internal-secret", "unknown", "secret", body, 401},
		{"internal-secret", "other", "other-secret", body, 404},
		{"internal-secret", "app", "secret", tokenBody(uuid.NewString()), 404},
		{"internal-secret", "app", "secret", body, 200},
	} {
		w := checkStatus(internal, tc.service, tc.client, tc.secret, tc.body)
		require.Equal(t, tc.status, w.Code)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.JSONEq(t, map[int]string{401: `{"error":"unauthorized"}`, 404: `{"error":"not_found"}`, 200: `{"revoked":false}`}[tc.status], w.Body.String())
	}
	for _, raw := range []string{
		"", "{}", "null", tokenBody("bad"), tokenBody("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"),
		tokenBody(strings.ReplaceAll(id, "-", "")), body + "{}", body + strings.Repeat(" ", 256),
		`{"jti":"` + id + `","client_id":"app"}`, `{"jti":"` + id + `","jti":"` + id + `"}`,
	} {
		w := checkStatus(internal, "internal-secret", "app", "secret", raw)
		require.Equal(t, 400, w.Code)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"error":"invalid_request"}`, w.Body.String())
	}
	require.NoError(t, p.db.Exec("UPDATE oidc_access_tokens SET expires_at=now()").Error)
	require.Equal(t, 404, checkStatus(internal, "internal-secret", "app", "secret", body).Code)
	require.NoError(t, p.db.Exec("ALTER TABLE oidc_access_tokens RENAME TO private_table").Error)
	w := checkStatus(internal, "internal-secret", "app", "secret", body)
	require.Equal(t, 503, w.Code)
	require.JSONEq(t, `{"error":"server_error"}`, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Contains(t, logs.String(), "category=access_status_failed")
	for _, sensitive := range []string{id, code, refresh, v, "eyJ", "secret", "private-credential", "person@example.com", "oidc_access_tokens"} {
		require.NotContains(t, logs.String(), sensitive)
	}
}

func TestAccessStatusFallsBackToPostgres(t *testing.T) {
	server := miniredis.RunT(t)
	p := newPrototypeWithCache(t, "http://127.0.0.1:8010", "redis://"+server.Addr())
	code, _, v := p.signIn(t)
	exchange := func() *httptest.ResponseRecorder { return p.exchange(code, v, "app", "secret", appCallback) }
	id, _ := accessID(t, p, exchange())
	internal := p.internalRouter()
	check := func() string {
		w := checkStatus(internal, "internal-secret", "app", "secret", tokenBody(id))
		require.Equal(t, 200, w.Code)
		requireTokenCacheHeaders(t, w)
		return w.Body.String()
	}
	require.JSONEq(t, `{"revoked":false}`, check())
	require.NotEmpty(t, server.Keys())
	server.Close()
	require.Equal(t, 400, exchange().Code)
	require.JSONEq(t, `{"revoked":true}`, check())
}

func TestCodeReplayOnlyRevokesItsSignIn(t *testing.T) {
	p := newPrototype(t)
	internal := p.internalRouter()
	code, cookie, v := p.signIn(t)
	exchange := func() *httptest.ResponseRecorder { return p.exchange(code, v, "app", "secret", appCallback) }
	initial := exchange()
	first, r1 := accessID(t, p, initial)
	var tokens struct {
		Access string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(initial.Body.Bytes(), &tokens))
	// Identity itself consumes access tokens at both provider endpoints.
	checkProvider := func(status int, active bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+tokens.Access)
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, r)
		require.Equal(t, status, w.Code)
		w = p.request("POST", "/oauth/introspect", url.Values{"token": {tokens.Access}}, nil, "app", "secret")
		require.Equal(t, 200, w.Code)
		var result struct{ Active bool }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		require.Equal(t, active, result.Active)
	}
	checkProvider(200, true)
	second, r2 := accessID(t, p, p.refresh(r1, "app", "secret"))
	require.NotEqual(t, first, second)
	var count int64
	require.NoError(t, p.db.Raw(`SELECT count(*) FROM oidc_sign_ins g
		JOIN oidc_refresh_families f ON g.id=f.sign_in_id JOIN oidc_access_tokens a ON g.id=a.sign_in_id
		WHERE g.state='issued' AND a.jti IN (?,?)`, first, second).Scan(&count).Error)
	require.EqualValues(t, 2, count)
	assertStatus := func(client, secret, id, expected string) {
		t.Helper()
		w := checkStatus(internal, "internal-secret", client, secret, tokenBody(id))
		require.Equal(t, 200, w.Code)
		require.JSONEq(t, `{"revoked":`+expected+`}`, w.Body.String())
	}
	for _, w := range []*httptest.ResponseRecorder{
		p.exchange(code, v, "app", "wrong", appCallback),
		p.exchange(code, v, "other", "other-secret", appCallback),
		p.exchange(code, v+"x", "app", "secret", appCallback),
		p.exchange(code, v, "app", "secret", appCallback+"/"),
		p.exchange("unknown", v, "app", "secret", appCallback),
	} {
		require.Contains(t, []int{400, 401}, w.Code)
	}
	assertStatus("app", "secret", first, "false")
	assertStatus("app", "secret", second, "false")

	// Reuse the same browser session for another sign-in and another client.
	another := func(client, secret, redirect string) (string, string) {
		q, verifier := authorizationQuery()
		q.Set("client_id", client)
		q.Set("redirect_uri", redirect)
		start := p.request("GET", "/authorize?"+q.Encode(), nil, cookie, "", "")
		p.browserCookie = start.Result().Cookies()[0]
		login := p.request("GET", pathFromLocation(t, start), nil, cookie, "", "")
		issued := p.request("GET", pathFromLocation(t, login), nil, cookie, "", "")
		u, err := url.Parse(issued.Header().Get("Location"))
		require.NoError(t, err)
		return accessID(t, p, p.exchange(u.Query().Get("code"), verifier, client, secret, redirect))
	}
	same, r3 := another("app", "secret", appCallback)
	other, r4 := another("other", "other-secret", "http://127.0.0.1:8013/callback")
	for range 2 {
		w := exchange()
		require.Equal(t, 400, w.Code)
		require.JSONEq(t, `{"error":"invalid_grant"}`, w.Body.String())
		assertStatus("app", "secret", first, "true")
		assertStatus("app", "secret", second, "true")
		assertStatus("app", "secret", same, "false")
		assertStatus("other", "other-secret", other, "false")
	}
	require.Equal(t, 400, p.refresh(r2, "app", "secret").Code)
	checkProvider(403, false)
	require.Equal(t, 200, p.refresh(r3, "app", "secret").Code)
	require.Equal(t, 200, p.refresh(r4, "other", "other-secret").Code)
}

func TestUserinfoRejectsIDToken(t *testing.T) {
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	res := p.exchange(code, v, "app", "secret", appCallback)
	require.Equal(t, 200, res.Code)

	var tokens struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	require.NoError(t, json.Unmarshal(res.Body.Bytes(), &tokens))
	require.NotEmpty(t, tokens.Access)
	require.NotEmpty(t, tokens.ID)

	// Verify the ID token is genuinely signed and valid so rejection comes from
	// token-type / tracked-access-ID enforcement rather than a malformed JWT.
	parsedID, err := jwt.ParseSigned(tokens.ID, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	var idClaims jwt.Claims
	require.NoError(t, parsedID.Claims(&p.signingKey.PublicKey, &idClaims))
	require.NotEmpty(t, idClaims.Subject)

	// Control: the companion access token succeeds at /userinfo.
	okReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	okReq.Header.Set("Authorization", "Bearer "+tokens.Access)
	okW := httptest.NewRecorder()
	p.router.ServeHTTP(okW, okReq)
	require.Equal(t, http.StatusOK, okW.Code)
	require.Contains(t, okW.Body.String(), `"email":"person@example.com"`)

	// Presenting the ID token as a Bearer token must be rejected.
	bearerReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+tokens.ID)
	bearerW := httptest.NewRecorder()
	p.router.ServeHTTP(bearerW, bearerReq)
	require.Equal(t, http.StatusForbidden, bearerW.Code)
	require.NotContains(t, bearerW.Body.String(), "person@example.com")
	require.NotContains(t, bearerW.Body.String(), idClaims.Subject)

	// Presenting the ID token in a POST form body must also be rejected.
	form := url.Values{"access_token": {tokens.ID}}.Encode()
	formReq := httptest.NewRequest(http.MethodPost, "/userinfo", strings.NewReader(form))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formW := httptest.NewRecorder()
	p.router.ServeHTTP(formW, formReq)
	require.Equal(t, http.StatusForbidden, formW.Code)
	require.NotContains(t, formW.Body.String(), "person@example.com")
	require.NotContains(t, formW.Body.String(), idClaims.Subject)
}
