package handlers

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// tokenResponseBuffer holds the provider's small JSON response until we know
// whether token storage failed in Postgres.
type tokenResponseBuffer struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *tokenResponseBuffer) Header() http.Header { return w.header }

func (w *tokenResponseBuffer) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *tokenResponseBuffer) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(value)
}

// tokenEndpoint delegates OAuth to ZITADEL. The library maps code and refresh
// lookup errors to invalid_grant, so request-local storage failures
// replace that response with a retryable error. Other provider 5xx bodies are also
// replaced because they can contain raw database error descriptions.
func tokenEndpoint(provider http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
		defer cancel()
		// ZITADEL returns a generic 500 for unsupported JWT authentication on
		// refresh. Its decoder accepts case variants and repeated form keys.
		r := c.Request
		if r.FormValue("grant_type") == string(oidc.GrantTypeRefreshToken) {
			for name, values := range r.Form {
				if strings.EqualFold(name, "client_assertion_type") && slices.Contains(values, oidc.ClientAssertionTypeJWTAssertion) {
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_client"})
					return
				}
			}
		}
		ctx, state := oidcprovider.TrackTokenRequest(ctx)
		ctx = oidcprovider.WithReplayHook(ctx, func(category string) {
			markFailure(c, category)
		})
		buffered := &tokenResponseBuffer{header: make(http.Header)}
		provider.ServeHTTP(buffered, c.Request.WithContext(ctx))

		status := buffered.status
		if status == 0 {
			status = http.StatusOK
		}
		if state.StorageFailed() || ctx.Err() != nil {
			markFailure(c, "token_store_failed")
			tokenServerError(c, http.StatusServiceUnavailable)
			return
		}
		if status >= http.StatusInternalServerError {
			tokenServerError(c, status)
			return
		}
		for name, values := range buffered.header {
			c.Writer.Header()[name] = append([]string(nil), values...)
		}
		tokenCacheHeaders(c)
		c.Status(status)
		_, _ = c.Writer.Write(buffered.body.Bytes())
	}
}

func tokenServerError(c *gin.Context, status int) {
	tokenCacheHeaders(c)
	c.AbortWithStatusJSON(status, gin.H{"error": "server_error"})
}

// withTokenCachePolicy covers early method errors and recovered panics too.
func withTokenCachePolicy(next gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenCacheHeaders(c)
		next(c)
	}
}

// tokenCacheHeaders prevents token responses from being stored by clients or proxies.
func tokenCacheHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
}
