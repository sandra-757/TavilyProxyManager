package services

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"

	"tavily-proxy/server/internal/models"
	"tavily-proxy/server/internal/secretbox"

	"gorm.io/gorm"
)

// Proxy-token enforcement errors. The HTTP layer maps quota to 429 and
// the rest to 401; the token value itself is never included.
var (
	ErrProxyTokenNotFound      = errors.New("proxy token not found")
	ErrProxyTokenExpired       = errors.New("proxy token expired")
	ErrProxyTokenInactive      = errors.New("proxy token inactive")
	ErrProxyTokenQuotaExceeded = errors.New("proxy token quota exceeded")
	ErrProxyTokenLegacyDelete  = errors.New("the legacy proxy token cannot be deleted; reset it to rotate it")
)

// ProxyTokenUpdate carries the mutable fields of a proxy token. Pointer
// fields distinguish "absent" from an explicit zero value; ExpiresAt is
// a *string so an empty string can clear the expiry: nil = unchanged,
// "" = clear, otherwise RFC3339.
type ProxyTokenUpdate struct {
	Name           *string `json:"name"`
	QuotaLimit     *int    `json:"quota_limit"`
	MonthlyRefresh *bool   `json:"monthly_refresh"`
	ExpiresAt      *string `json:"expires_at"`
	IsActive       *bool   `json:"is_active"`
}

// ResolvedProxyToken is the result of resolving a presented credential
// on the proxy surface: either the admin key (unmetered superset) or
// one concrete proxy token record.
type ResolvedProxyToken struct {
	IsAdmin bool
	Token   *models.ProxyToken
}

// ProxyTokenService owns the proxy_tokens table: creation, resolution,
// per-request accounting and the one-time migration of the legacy
// single proxy key (settings.proxy_key) into a token row.
//
// Accounting rules (quota = 1 per client proxy request, counted once
// in TavilyProxy.Do, before cache lookup and before pool-key retries):
//   - UsedTotal is cumulative and never resets.
//   - UsedToday resets when the Asia/Shanghai calendar day changes.
//   - UsedPeriod resets when the Asia/Shanghai calendar month changes,
//     but only when MonthlyRefresh is on; otherwise the period is the
//     token's lifetime (PeriodKey "lifetime") and UsedPeriod tracks the
//     lifetime total.
//   - UsedMonth/MonthKey track current-calendar-month usage
//     independently of MonthlyRefresh, so flipping the switch on
//     mid-month restores UsedPeriod from the month's actual usage
//     instead of resetting it to 0 (the old behaviour silently
//     discarded this month's usage from the period counter).
//   - QuotaLimit 0 means unlimited.
type ProxyTokenService struct {
	db     *gorm.DB
	logger *slog.Logger
	cipher *secretbox.Cipher
	master *MasterKeyService
	loc    *time.Location
	nowFn  func() time.Time
}

func NewProxyTokenService(db *gorm.DB, logger *slog.Logger) *ProxyTokenService {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		// Minimal environments may lack tzdata; Asia/Shanghai is UTC+8
		// with no daylight saving, so a fixed zone is equivalent.
		loc = time.FixedZone("CST", 8*3600)
	}
	return &ProxyTokenService{db: db, logger: logger, loc: loc, nowFn: time.Now}
}

func (s *ProxyTokenService) WithCipher(c *secretbox.Cipher) *ProxyTokenService {
	s.cipher = c
	return s
}

func (s *ProxyTokenService) WithMaster(m *MasterKeyService) *ProxyTokenService {
	s.master = m
	return s
}

func (s *ProxyTokenService) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// ensureMonthCounters rolls the independently tracked current-month
// counter forward. It never discards a counter except at a real month
// boundary. Rows written by older binaries have an empty MonthKey;
// they are backfilled from what is known, and the approximation is
// documented: a token created in the current month has all of its
// lifetime usage in this month, otherwise only today's usage (if any)
// is known to be in this month, and anything older is unknowable
// from the counters alone, so it is counted as 0.
func (s *ProxyTokenService) ensureMonthCounters(t *models.ProxyToken, now time.Time) {
	monthKey := now.Format("2006-01")
	todayKey := now.Format("2006-01-02")
	if t.MonthKey == "" {
		if t.CreatedAt.In(s.loc).Format("2006-01") == monthKey {
			t.UsedMonth = t.UsedTotal
		} else if t.TodayKey == todayKey {
			t.UsedMonth = t.UsedToday
		} else {
			t.UsedMonth = 0
		}
		t.MonthKey = monthKey
		return
	}
	if t.MonthKey != monthKey {
		t.UsedMonth = 0
		t.MonthKey = monthKey
	}
}

// BackfillMonthCounters fills UsedMonth/MonthKey for rows written by
// older binaries (MonthKey == "") and reconciles UsedPeriod with the
// tracked month usage for monthly-refresh tokens whose period is the
// current month -- that repairs counters left inconsistent by the old
// flip behaviour, which reset UsedPeriod to 0. It returns how many
// rows it changed.
func (s *ProxyTokenService) BackfillMonthCounters(ctx context.Context) (int, error) {
	var tokens []models.ProxyToken
	if err := s.db.WithContext(ctx).Find(&tokens).Error; err != nil {
		return 0, err
	}
	now := s.now().In(s.loc)
	monthKey := now.Format("2006-01")
	changed := 0
	for i := range tokens {
		t := &tokens[i]
		if t.MonthKey != "" {
			continue
		}
		s.ensureMonthCounters(t, now)
		if t.MonthlyRefresh && t.PeriodKey == monthKey {
			t.UsedPeriod = t.UsedMonth
		}
		if err := s.db.WithContext(ctx).Save(t).Error; err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

func (s *ProxyTokenService) encryptToken(plain string) string {
	if s.cipher == nil {
		return plain
	}
	enc, err := s.cipher.Encrypt(plain)
	if err != nil {
		s.logger.Error("proxy token encryption failed", "err", err)
		return plain
	}
	return enc
}

func (s *ProxyTokenService) decryptRecord(t *models.ProxyToken) {
	if s.cipher == nil || t == nil {
		return
	}
	dec, err := s.cipher.Decrypt(t.Token)
	if err != nil {
		s.logger.Error("proxy token decryption failed", "token_id", t.ID, "err", err)
		return
	}
	t.Token = dec
}

func generateProxyTokenSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// List returns all tokens with values decrypted, ordered by id.
func (s *ProxyTokenService) List(ctx context.Context) ([]models.ProxyToken, error) {
	var tokens []models.ProxyToken
	if err := s.db.WithContext(ctx).Order("id").Find(&tokens).Error; err != nil {
		return nil, err
	}
	for i := range tokens {
		s.decryptRecord(&tokens[i])
	}
	return tokens, nil
}

// findByPlain returns the token whose decrypted value equals plain, or
// nil. The table is small (tens of rows); ciphertext is randomised so
// this must compare after decryption, like KeyService.Create does.
func (s *ProxyTokenService) findByPlain(ctx context.Context, plain string) (*models.ProxyToken, error) {
	tokens, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if subtle.ConstantTimeCompare([]byte(tokens[i].Token), []byte(plain)) == 1 {
			return &tokens[i], nil
		}
	}
	return nil, nil
}

// Get returns one token by id, decrypted.
func (s *ProxyTokenService) Get(ctx context.Context, id uint) (*models.ProxyToken, error) {
	var token models.ProxyToken
	if err := s.db.WithContext(ctx).First(&token, id).Error; err != nil {
		return nil, err
	}
	s.decryptRecord(&token)
	return &token, nil
}

// GetLegacy returns the token row migrated from the old single proxy
// key, if one exists.
func (s *ProxyTokenService) GetLegacy(ctx context.Context) (*models.ProxyToken, error) {
	var token models.ProxyToken
	if err := s.db.WithContext(ctx).Where("is_legacy = ?", true).First(&token).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	s.decryptRecord(&token)
	return &token, nil
}

// GetLegacyPlain returns the current value of the legacy proxy token,
// or "" when there is none.
func (s *ProxyTokenService) GetLegacyPlain(ctx context.Context) (string, error) {
	legacy, err := s.GetLegacy(ctx)
	if err != nil || legacy == nil {
		return "", err
	}
	return legacy.Token, nil
}

// MigrateLegacy creates the legacy proxy-key token on first startup:
// only when the table is completely empty, so deleting the legacy
// token later is never undone by a restart. It never rotates the
// value. Returns true when it created the row.
func (s *ProxyTokenService) MigrateLegacy(ctx context.Context) (bool, error) {
	if s.master == nil {
		return false, nil
	}
	legacy := strings.TrimSpace(s.master.GetProxy())
	if legacy == "" {
		return false, nil
	}
	var count int64
	if err := s.db.WithContext(ctx).Model(&models.ProxyToken{}).Count(&count).Error; err != nil {
		return false, err
	}
	if count > 0 {
		// Already migrated (or tokens were created another way): make
		// sure the matching row carries the legacy flag.
		if found, err := s.findByPlain(ctx, legacy); err == nil && found != nil && !found.IsLegacy {
			_ = s.db.WithContext(ctx).Model(&models.ProxyToken{}).Where("id = ?", found.ID).Update("is_legacy", true).Error
		}
		return false, nil
	}
	now := s.now().In(s.loc)
	record := models.ProxyToken{
		Token:          s.encryptToken(legacy),
		Name:           "默认",
		QuotaLimit:     0,
		MonthlyRefresh: false,
		UsedTotal:      0,
		UsedPeriod:     0,
		UsedToday:      0,
		UsedMonth:      0,
		MonthKey:       now.Format("2006-01"),
		PeriodKey:      "lifetime",
		TodayKey:       now.Format("2006-01-02"),
		IsActive:       true,
		IsLegacy:       true,
	}
	if err := s.db.WithContext(ctx).Create(&record).Error; err != nil {
		return false, err
	}
	s.logger.Info("migrated legacy proxy key into proxy_tokens", "token_id", record.ID)
	return true, nil
}

// SyncLegacyValue updates the legacy token row after the old
// /api/settings/proxy-key/reset endpoint rotated the settings value.
func (s *ProxyTokenService) SyncLegacyValue(ctx context.Context, plain string) error {
	legacy, err := s.GetLegacy(ctx)
	if err != nil || legacy == nil {
		return err
	}
	return s.db.WithContext(ctx).Model(&models.ProxyToken{}).Where("id = ?", legacy.ID).Update("token", s.encryptToken(plain)).Error
}

// Resolve maps a presented credential to the admin key or one token
// row. Unknown or empty values yield ErrProxyTokenNotFound; the
// caller decides the HTTP status.
func (s *ProxyTokenService) Resolve(ctx context.Context, token string) (ResolvedProxyToken, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return ResolvedProxyToken{}, ErrProxyTokenNotFound
	}
	if s.master != nil && s.master.Authenticate(token) {
		return ResolvedProxyToken{IsAdmin: true}, nil
	}
	if found, err := s.findByPlain(ctx, token); err != nil {
		return ResolvedProxyToken{}, err
	} else if found != nil {
		return ResolvedProxyToken{Token: found}, nil
	}
	// Legacy value present in settings but no matching row (e.g. the
	// table was created by an older binary): migrate lazily and retry.
	if s.master != nil && token == s.master.GetProxy() {
		if _, err := s.MigrateLegacy(ctx); err == nil {
			if found, err := s.findByPlain(ctx, token); err == nil && found != nil {
				return ResolvedProxyToken{Token: found}, nil
			}
		}
	}
	return ResolvedProxyToken{}, ErrProxyTokenNotFound
}

// CheckAndConsume applies day/month rollover, enforces active/expiry/
// quota, and increments all three counters, atomically. It is called
// exactly once per client proxy request, from TavilyProxy.Do.
func (s *ProxyTokenService) CheckAndConsume(ctx context.Context, id uint) (*models.ProxyToken, error) {
	var result models.ProxyToken
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&result, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrProxyTokenNotFound
			}
			return err
		}
		now := s.now().In(s.loc)
		todayKey := now.Format("2006-01-02")
		if result.TodayKey != todayKey {
			result.UsedToday = 0
			result.TodayKey = todayKey
		}
		s.ensureMonthCounters(&result, now)
		if result.MonthlyRefresh {
			periodKey := now.Format("2006-01")
			if result.PeriodKey != periodKey {
				result.UsedPeriod = 0
				result.PeriodKey = periodKey
			} else {
				// The period counter must track the month's actual
				// usage; reconcile rows left inconsistent by the
				// old flip behaviour, which reset it to 0.
				result.UsedPeriod = result.UsedMonth
			}
		} else if result.PeriodKey != "lifetime" {
			result.PeriodKey = "lifetime"
			result.UsedPeriod = result.UsedTotal
		}
		if !result.IsActive {
			return ErrProxyTokenInactive
		}
		if result.ExpiresAt != nil && now.After(*result.ExpiresAt) {
			return ErrProxyTokenExpired
		}
		if result.QuotaLimit > 0 && result.UsedPeriod >= result.QuotaLimit {
			return ErrProxyTokenQuotaExceeded
		}
		result.UsedTotal++
		result.UsedPeriod++
		result.UsedToday++
		result.UsedMonth++
		if err := tx.Save(&result).Error; err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.decryptRecord(&result)
	return &result, nil
}

// Create generates a fresh token value (returned once, in plain) and
// stores it encrypted.
func (s *ProxyTokenService) Create(ctx context.Context, name string, quotaLimit int, monthlyRefresh bool, expiresAt *time.Time) (*models.ProxyToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Token"
	}
	if quotaLimit < 0 {
		quotaLimit = 0
	}
	plain, err := generateProxyTokenSecret()
	if err != nil {
		return nil, "", err
	}
	if found, err := s.findByPlain(ctx, plain); err != nil {
		return nil, "", err
	} else if found != nil {
		return nil, "", errors.New("token collision, retry")
	}
	now := s.now().In(s.loc)
	periodKey := "lifetime"
	if monthlyRefresh {
		periodKey = now.Format("2006-01")
	}
	record := models.ProxyToken{
		Token:          s.encryptToken(plain),
		Name:           name,
		QuotaLimit:     quotaLimit,
		MonthlyRefresh: monthlyRefresh,
		UsedTotal:      0,
		UsedPeriod:     0,
		UsedToday:      0,
		UsedMonth:      0,
		MonthKey:       now.Format("2006-01"),
		PeriodKey:      periodKey,
		TodayKey:       now.Format("2006-01-02"),
		ExpiresAt:      expiresAt,
		IsActive:       true,
		IsLegacy:       false,
	}
	if err := s.db.WithContext(ctx).Create(&record).Error; err != nil {
		return nil, "", err
	}
	stored := record
	stored.Token = plain
	return &stored, plain, nil
}

// Update edits a token's metadata. Changing MonthlyRefresh re-bases
// the period counter: turning it on restores the period from the
// current calendar month's tracked usage (never resets it to 0),
// turning it off makes the period the lifetime total.
func (s *ProxyTokenService) Update(ctx context.Context, id uint, upd ProxyTokenUpdate) (*models.ProxyToken, error) {
	var token models.ProxyToken
	if err := s.db.WithContext(ctx).First(&token, id).Error; err != nil {
		return nil, err
	}
	if upd.Name != nil {
		name := strings.TrimSpace(*upd.Name)
		if name != "" {
			token.Name = name
		}
	}
	if upd.QuotaLimit != nil && *upd.QuotaLimit >= 0 {
		token.QuotaLimit = *upd.QuotaLimit
	}
	if upd.MonthlyRefresh != nil && *upd.MonthlyRefresh != token.MonthlyRefresh {
		token.MonthlyRefresh = *upd.MonthlyRefresh
		now := s.now().In(s.loc)
		s.ensureMonthCounters(&token, now)
		if token.MonthlyRefresh {
			token.PeriodKey = now.Format("2006-01")
			token.UsedPeriod = token.UsedMonth
		} else {
			token.PeriodKey = "lifetime"
			token.UsedPeriod = token.UsedTotal
		}
	}
	if upd.ExpiresAt != nil {
		if strings.TrimSpace(*upd.ExpiresAt) == "" {
			token.ExpiresAt = nil
		} else {
			parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*upd.ExpiresAt))
			if err != nil {
				return nil, err
			}
			token.ExpiresAt = &parsed
		}
	}
	if upd.IsActive != nil {
		token.IsActive = *upd.IsActive
	}
	plain := token.Token
	if err := s.db.WithContext(ctx).Save(&token).Error; err != nil {
		return nil, err
	}
	token.Token = plain
	s.decryptRecord(&token)
	return &token, nil
}

// Delete removes a token. The legacy token cannot be deleted: it is
// the value the old single-token endpoints expose, so deleting it
// would silently revoke the token existing clients use. Reset it to
// rotate it instead.
func (s *ProxyTokenService) Delete(ctx context.Context, id uint) error {
	var token models.ProxyToken
	if err := s.db.WithContext(ctx).First(&token, id).Error; err != nil {
		return err
	}
	if token.IsLegacy {
		return ErrProxyTokenLegacyDelete
	}
	return s.db.WithContext(ctx).Delete(&models.ProxyToken{}, id).Error
}

// Reset generates a fresh value for a token (returned once, in plain).
// For the legacy token it also updates settings.proxy_key so the old
// endpoint stays in sync.
func (s *ProxyTokenService) Reset(ctx context.Context, id uint) (*models.ProxyToken, string, error) {
	var token models.ProxyToken
	if err := s.db.WithContext(ctx).First(&token, id).Error; err != nil {
		return nil, "", err
	}
	plain, err := generateProxyTokenSecret()
	if err != nil {
		return nil, "", err
	}
	if err := s.db.WithContext(ctx).Model(&models.ProxyToken{}).Where("id = ?", id).Update("token", s.encryptToken(plain)).Error; err != nil {
		return nil, "", err
	}
	if token.IsLegacy && s.master != nil {
		if err := s.master.SetProxy(ctx, plain); err != nil {
			s.logger.Error("legacy proxy token reset: settings sync failed", "token_id", id, "err", err)
			return nil, "", err
		}
	}
	token.Token = plain
	return &token, plain, nil
}
