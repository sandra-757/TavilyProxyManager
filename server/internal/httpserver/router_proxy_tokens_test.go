package httpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tavily-proxy/server/internal/db"
	"tavily-proxy/server/internal/secretbox"
	"tavily-proxy/server/internal/services"
)

type proxyTokenTestEnv struct {
	router http.Handler
	master *services.MasterKeyService
	tokens *services.ProxyTokenService
	admin  string
}

func setupProxyTokenRouter(t *testing.T) *proxyTokenTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"request_id":"t","results":[]}`))
	}))
	t.Cleanup(upstream.Close)

	database, err := db.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := database.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })

	ctx := context.Background()
	master := services.NewMasterKeyService(database, logger)
	if err := master.LoadOrCreate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	tokens := services.NewProxyTokenService(database, logger).WithCipher(cipher).WithMaster(master)
	if _, err := tokens.MigrateLegacy(ctx); err != nil {
		t.Fatal(err)
	}
	keys := services.NewKeyService(database, logger)
	if _, err := keys.Create(ctx, "tvly-pool-1234567890abcdef", "pool", 1000); err != nil {
		t.Fatal(err)
	}
	proxy := services.NewTavilyProxy(upstream.URL, 5*time.Second, keys, nil, nil, logger).WithProxyTokens(tokens)
	router := NewRouter(Dependencies{
		MasterKeyService:  master,
		ProxyTokenService: tokens,
		TavilyProxy:       proxy,
		KeyService:        keys,
		Database:          database,
	})
	return &proxyTokenTestEnv{router: router, master: master, tokens: tokens, admin: master.Get()}
}

func (e *proxyTokenTestEnv) do(t *testing.T, method, path, token, body string) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func TestProxyTokens_AdminCRUDAndMasking(t *testing.T) {
	env := setupProxyTokenRouter(t)

	// List: only the migrated legacy token, value masked.
	code, body := env.do(t, http.MethodGet, "/api/proxy-tokens", env.admin, "")
	if code != http.StatusOK {
		t.Fatalf("list: got %d want 200", code)
	}
	var list struct {
		Items []struct {
			ID       uint   `json:"id"`
			Token    string `json:"token"`
			Name     string `json:"name"`
			IsLegacy bool   `json:"is_legacy"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || !list.Items[0].IsLegacy || list.Items[0].Name != "默认" {
		t.Fatalf("unexpected list: %+v", list.Items)
	}
	if strings.Contains(list.Items[0].Token, env.master.GetProxy()) {
		t.Fatalf("list leaked the full token value")
	}

	// Create: full value returned exactly once.
	code, body = env.do(t, http.MethodPost, "/api/proxy-tokens", env.admin,
		`{"name":"client-b","quota_limit":5,"monthly_refresh":true}`)
	if code != http.StatusOK {
		t.Fatalf("create: got %d body %s", code, body)
	}
	var created struct {
		Item struct {
			ID    uint   `json:"id"`
			Token string `json:"token"`
			Name  string `json:"name"`
		} `json:"item"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	if created.Token == "" || created.Token == created.Item.Token {
		t.Fatalf("create must return the full value once, masked in the item")
	}
	plain := created.Token

	// The raw endpoint returns the full value to admins only.
	code, body = env.do(t, http.MethodGet, "/api/proxy-tokens/"+strconv.Itoa(int(created.Item.ID))+"/raw", env.admin, "")
	if code != http.StatusOK {
		t.Fatalf("raw: got %d want 200", code)
	}
	var raw struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &raw); err != nil || raw.Token != plain {
		t.Fatalf("raw value mismatch")
	}
	if code, _ := env.do(t, http.MethodGet, "/api/proxy-tokens/"+strconv.Itoa(int(created.Item.ID))+"/raw", plain, ""); code != http.StatusUnauthorized {
		t.Fatalf("raw with proxy token: got %d want 401", code)
	}

	// Proxy tokens cannot use the admin plane.
	if code, _ := env.do(t, http.MethodGet, "/api/proxy-tokens", plain, ""); code != http.StatusUnauthorized {
		t.Fatalf("proxy token on admin api: got %d want 401", code)
	}

	// Update quota, then delete.
	code, _ = env.do(t, http.MethodPut, "/api/proxy-tokens/"+strconv.Itoa(int(created.Item.ID)), env.admin, `{"quota_limit":10}`)
	if code != http.StatusOK {
		t.Fatalf("update: got %d", code)
	}
	code, _ = env.do(t, http.MethodDelete, "/api/proxy-tokens/"+strconv.Itoa(int(created.Item.ID)), env.admin, "")
	if code != http.StatusOK {
		t.Fatalf("delete: got %d", code)
	}
	// The legacy token cannot be deleted.
	code, body = env.do(t, http.MethodDelete, "/api/proxy-tokens/"+strconv.Itoa(int(list.Items[0].ID)), env.admin, "")
	if code != http.StatusBadRequest {
		t.Fatalf("delete legacy: got %d want 400 body %s", code, body)
	}
}

func TestProxyTokens_QuotaExpiryAndAdminUnmetered(t *testing.T) {
	env := setupProxyTokenRouter(t)
	ctx := context.Background()

	// Quota 1 token: first proxy call 200, second 429.
	_, plain, err := env.tokens.Create(ctx, "quota1", 1, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := env.do(t, http.MethodGet, "/usage", plain, ""); code != http.StatusOK {
		t.Fatalf("first use: got %d want 200", code)
	}
	if code, body := env.do(t, http.MethodGet, "/usage", plain, ""); code != http.StatusTooManyRequests {
		t.Fatalf("second use: got %d want 429 body %s", code, body)
	}
	got, _ := env.tokens.Get(ctx, mustResolveID(t, env, plain))
	if got.UsedTotal != 1 || got.UsedPeriod != 1 || got.UsedToday != 1 {
		t.Fatalf("counters after quota test: total=%d period=%d today=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday)
	}

	// Expired token: 401, never forwarded.
	past := time.Now().Add(-time.Hour)
	_, expiredPlain, err := env.tokens.Create(ctx, "expired", 0, false, &past)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := env.do(t, http.MethodGet, "/usage", expiredPlain, ""); code != http.StatusUnauthorized {
		t.Fatalf("expired use: got %d want 401", code)
	}

	// Legacy proxy token still works.
	if code, _ := env.do(t, http.MethodGet, "/usage", env.master.GetProxy(), ""); code != http.StatusOK {
		t.Fatalf("legacy token: got %d want 200", code)
	}
	legacy, err := env.tokens.GetLegacy(ctx)
	if err != nil || legacy == nil {
		t.Fatal(err)
	}
	if legacy.UsedTotal < 1 {
		t.Fatalf("legacy counters did not move: %+v", legacy)
	}

	// Admin key is unmetered: ten calls, all 200.
	for i := 0; i < 10; i++ {
		if code, _ := env.do(t, http.MethodGet, "/usage", env.admin, ""); code != http.StatusOK {
			t.Fatalf("admin use %d: got %d want 200", i+1, code)
		}
	}

	// Unknown token: 401.
	if code, _ := env.do(t, http.MethodGet, "/usage", "definitely-not-a-token", ""); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: got %d want 401", code)
	}
}

func mustResolveID(t *testing.T, env *proxyTokenTestEnv, plain string) uint {
	t.Helper()
	res, err := env.tokens.Resolve(context.Background(), plain)
	if err != nil || res.Token == nil {
		t.Fatalf("resolve: %v", err)
	}
	return res.Token.ID
}
