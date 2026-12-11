package httpserver

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"tavily-proxy/server/internal/models"
	"tavily-proxy/server/internal/services"
	"tavily-proxy/server/internal/util"
)

// proxyTokenDTO is the admin-plane view of a proxy token. The value is
// masked; the full value is returned exactly once, at creation/reset
// time, under the separate "token" field of the create/reset response.
type proxyTokenDTO struct {
	ID             uint    `json:"id"`
	Token          string  `json:"token"`
	Name           string  `json:"name"`
	QuotaLimit     int     `json:"quota_limit"`
	MonthlyRefresh bool    `json:"monthly_refresh"`
	UsedTotal      int     `json:"used_total"`
	UsedPeriod     int     `json:"used_period"`
	UsedToday      int     `json:"used_today"`
	UsedMonth      int     `json:"used_month"`
	ExpiresAt      *string `json:"expires_at"`
	IsActive       bool    `json:"is_active"`
	IsLegacy       bool    `json:"is_legacy"`
	CreatedAt      string  `json:"created_at"`
}

func proxyTokenToDTO(t *models.ProxyToken) proxyTokenDTO {
	var expires *string
	if t.ExpiresAt != nil {
		v := t.ExpiresAt.Format(time.RFC3339)
		expires = &v
	}
	return proxyTokenDTO{
		ID:             t.ID,
		Token:          util.MaskAPIKey(t.Token),
		Name:           t.Name,
		QuotaLimit:     t.QuotaLimit,
		MonthlyRefresh: t.MonthlyRefresh,
		UsedTotal:      t.UsedTotal,
		UsedPeriod:     t.UsedPeriod,
		UsedToday:      t.UsedToday,
		UsedMonth:      t.UsedMonth,
		ExpiresAt:      expires,
		IsActive:       t.IsActive,
		IsLegacy:       t.IsLegacy,
		CreatedAt:      t.CreatedAt.Format(time.RFC3339),
	}
}

func handleListProxyTokens(c *gin.Context, tokens *services.ProxyTokenService) {
	items, err := tokens.List(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "db_error"})
		return
	}
	out := make([]proxyTokenDTO, 0, len(items))
	for i := range items {
		out = append(out, proxyTokenToDTO(&items[i]))
	}
	c.JSON(http.StatusOK, gin.H{"items": out})
}

func handleCreateProxyToken(c *gin.Context, tokens *services.ProxyTokenService) {
	var body struct {
		Name           string  `json:"name"`
		QuotaLimit     *int    `json:"quota_limit"`
		MonthlyRefresh *bool   `json:"monthly_refresh"`
		ExpiresAt      *string `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	quota := 0
	if body.QuotaLimit != nil {
		quota = *body.QuotaLimit
	}
	if quota < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_quota_limit"})
		return
	}
	monthly := false
	if body.MonthlyRefresh != nil {
		monthly = *body.MonthlyRefresh
	}
	var expires *time.Time
	if body.ExpiresAt != nil && strings.TrimSpace(*body.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*body.ExpiresAt))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_expires_at"})
			return
		}
		expires = &parsed
	}
	created, plain, err := tokens.Create(c.Request.Context(), body.Name, quota, monthly, expires)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "create_failed"})
		return
	}
	// The full value is delivered exactly once, here.
	c.JSON(http.StatusOK, gin.H{"item": proxyTokenToDTO(created), "token": plain})
}

func handleUpdateProxyToken(c *gin.Context, tokens *services.ProxyTokenService, idStr string) {
	id, err := parseUintParam(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_id"})
		return
	}
	var body services.ProxyTokenUpdate
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if body.QuotaLimit != nil && *body.QuotaLimit < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_quota_limit"})
		return
	}
	updated, err := tokens.Update(c.Request.Context(), uint(id), body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "update_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": proxyTokenToDTO(updated)})
}

// handleGetProxyTokenRaw returns the full token value for one row.
// Admin-only, like /api/keys/:id/raw: the list endpoint only ever
// returns the masked value.
func handleGetProxyTokenRaw(c *gin.Context, tokens *services.ProxyTokenService, idStr string) {
	id, err := parseUintParam(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_id"})
		return
	}
	token, err := tokens.Get(c.Request.Context(), uint(id))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": token.Token})
}

func handleDeleteProxyToken(c *gin.Context, tokens *services.ProxyTokenService, idStr string) {
	id, err := parseUintParam(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_id"})
		return
	}
	if err := tokens.Delete(c.Request.Context(), uint(id)); err != nil {
		if errors.Is(err, services.ErrProxyTokenLegacyDelete) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot_delete_legacy"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "delete_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func handleResetProxyToken(c *gin.Context, tokens *services.ProxyTokenService, idStr string) {
	id, err := parseUintParam(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_id"})
		return
	}
	updated, plain, err := tokens.Reset(c.Request.Context(), uint(id))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "reset_failed"})
		return
	}
	// The full value is delivered exactly once, here.
	c.JSON(http.StatusOK, gin.H{"item": proxyTokenToDTO(updated), "token": plain})
}
