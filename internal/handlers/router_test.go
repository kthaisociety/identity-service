package handlers

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/kthaisociety/identity-service/internal/safelog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCCORS(t *testing.T) {
	p := newPrototype(t)
	request := func(router http.Handler, path, method, preflight string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Origin", "https://unrelated.example")
		if preflight != "" {
			r.Header.Set("Access-Control-Request-Method", preflight)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Credentials"), "%s %s", method, path)
		return w
	}

	for _, path := range []string{"/keys", "/.well-known/openid-configuration"} {
		for _, method := range []string{"GET", "HEAD"} {
			w := request(p.router, path, method, "")
			assert.Equal(t, http.StatusOK, w.Code, path)
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), path)
			w = request(p.router, path, "OPTIONS", method)
			assert.Equal(t, http.StatusNoContent, w.Code, path)
			assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"), path)
			assert.Equal(t, method, w.Header().Get("Access-Control-Allow-Methods"), path)
			assert.Empty(t, w.Body.String(), path)
		}
		w := request(p.router, path, "OPTIONS", "POST")
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), path)

		// A browser may read metadata, but cannot send an Authorization header.
		r := httptest.NewRequest(http.MethodOptions, path, nil)
		r.Header.Set("Origin", "https://unrelated.example")
		r.Header.Set("Access-Control-Request-Method", "GET")
		r.Header.Set("Access-Control-Request-Headers", "authorization")
		w = httptest.NewRecorder()
		p.router.ServeHTTP(w, r)
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), path)
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Headers"), path)
	}

	for _, tc := range []struct {
		router       http.Handler
		path, method string
	}{
		{p.router, "/authorize", "GET"},
		{p.router, "/authorize/callback", "GET"},
		{p.router, "/end_session", "GET"},
		{p.internal, "/oauth/token", "POST"},
		{p.internal, "/revoke", "POST"},
		{p.internal, "/userinfo", "GET"},
		{p.internal, statusRoute, "POST"},
	} {
		w := request(tc.router, tc.path, tc.method, "")
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), tc.path)
		w = request(tc.router, tc.path, "OPTIONS", tc.method)
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), tc.path)
	}

	// Exercise the provider callback past the browser binding check, too.
	state, binding, _ := p.beginGoogle(t)
	callback := p.request("GET", "/auth/callback?state="+url.QueryEscape(state)+"&code=valid", nil, binding, "", "")
	require.Equal(t, http.StatusFound, callback.Code)
	r := httptest.NewRequest(http.MethodGet, pathFromLocation(t, callback), nil)
	require.Equal(t, "/authorize/callback", r.URL.Path)
	r.AddCookie(binding)
	r.Header.Set("Origin", "https://unrelated.example")
	w := httptest.NewRecorder()
	p.router.ServeHTTP(w, r)
	require.Equal(t, http.StatusFound, w.Code)
	assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
	assert.Empty(t, w.Header().Get("Access-Control-Allow-Credentials"))
}

func captureSafeLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	previous := slog.Default()
	output := new(bytes.Buffer)
	slog.SetDefault(safelog.New(output))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return output
}

func healthyDB(context.Context) error { return nil }

func get(r http.Handler, path, secret string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if secret != "" {
		req.Header.Set("X-Service-Secret", secret)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestHealthOnBothListeners(t *testing.T) {
	gin.SetMode(gin.TestMode)
	d := Deps{PingDB: healthyDB, ServiceSecret: "s3cret"}

	assert.Equal(t, http.StatusOK, get(NewPublicRouter(d), "/health", "").Code)
	assert.Equal(t, http.StatusOK, get(NewInternalRouter(d), "/health", "").Code)
}

func TestHealthReportsAnUnreachableDatabase(t *testing.T) {
	gin.SetMode(gin.TestMode)
	d := Deps{PingDB: func(context.Context) error { return errors.New("connection refused") }}

	w := get(NewPublicRouter(d), "/health", "")

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.NotContains(t, w.Body.String(), "connection refused")
}

func TestServiceSecret(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newRouter := func(secret string) *gin.Engine {
		r := gin.New()
		r.GET("/v1/ping", requireServiceSecret(secret), func(c *gin.Context) { c.Status(http.StatusOK) })
		return r
	}

	r := newRouter("s3cret")
	assert.Equal(t, http.StatusUnauthorized, get(r, "/v1/ping", "").Code)
	assert.Equal(t, http.StatusUnauthorized, get(r, "/v1/ping", "wrong").Code)
	assert.Equal(t, http.StatusOK, get(r, "/v1/ping", "s3cret").Code)

	// An empty configured secret rejects everything.
	assert.Equal(t, http.StatusUnauthorized, get(newRouter(""), "/v1/ping", "anything").Code)
}

func TestRecoveredPanicLogsOnlyItsCategory(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logs := captureSafeLogs(t)
	r := NewInternalRouter(Deps{PingDB: func(context.Context) error { panic("panic-secret-sentinel") }})

	w := get(r, "/health?code=code-secret-sentinel&email=person@example.com", "")
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("category=panic_recovered")))
	require.Contains(t, logs.String(), "listener=internal")
	for _, secret := range []string{"panic-secret-sentinel", "code-secret-sentinel", "person@example.com"} {
		require.NotContains(t, logs.String(), secret)
	}
	t.Logf("safe log output:\n%s", logs.String())
}

func TestOIDCErrorRedirectLogsWithoutItsURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logs := captureSafeLogs(t)
	r := gin.New()
	r.Use(failureLogging("public"), safeRecovery())
	r.GET("/authorize", func(c *gin.Context) {
		c.Redirect(http.StatusFound, "https://app.example/callback?error=access_denied&state=state-secret-sentinel")
	})

	w := get(r, "/authorize?code=code-secret-sentinel", "")
	require.Equal(t, http.StatusFound, w.Code)
	require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("category=authorization_failed")))
	for _, secret := range []string{"state-secret-sentinel", "code-secret-sentinel", "app.example", "access_denied"} {
		require.NotContains(t, logs.String(), secret)
	}
	t.Logf("safe log output:\n%s", logs.String())
}
