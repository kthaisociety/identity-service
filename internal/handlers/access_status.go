package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/oidcprovider"
)

func accessTokenStatus(store *oidcprovider.Store) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		defer cancel()
		client, secret, ok := c.Request.BasicAuth()
		if !ok || store.AuthorizeClientIDSecret(ctx, client, secret) != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		jti, ok := readTokenID(http.MaxBytesReader(c.Writer, c.Request.Body, 256))
		if !ok || c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
			return
		}
		revoked, err := store.AccessTokenRevoked(ctx, client, jti)
		switch {
		case errors.Is(err, oidcprovider.ErrAccessTokenUnknown):
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		case err != nil:
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server_error"})
		default:
			c.JSON(http.StatusOK, gin.H{"revoked": revoked})
		}
	}
}

// Accept exactly one lowercase jti field, without duplicate keys or trailing JSON.
func readTokenID(body io.Reader) (string, bool) {
	d := json.NewDecoder(body)
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return "", false
	}
	key, err := d.Token()
	var value string
	if err != nil || key != "jti" || d.Decode(&value) != nil || d.More() {
		return "", false
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return "", false
	}
	id, err := uuid.Parse(value)
	return value, err == nil && id.String() == value
}
