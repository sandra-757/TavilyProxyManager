package mcpserver

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tavily-proxy/server/internal/db"
	"tavily-proxy/server/internal/secretbox"
	"tavily-proxy/server/internal/services"
)

// A proxy token's quota is enforced per MCP tool call, counted once
// per call in TavilyProxy.Do. This also proves the HTTP request
// context (where the token was resolved at auth time) reaches the
// tool handler through the MCP SDK.
func TestMCPProxyToken_QuotaEnforcedPerToolCall(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	database, err := db.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("db handle: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	master := services.NewMasterKeyService(database, logger)
	if err := master.LoadOrCreate(ctx); err != nil {
		t.Fatalf("master key init: %v", err)
	}
	cipher, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	tokens := services.NewProxyTokenService(database, logger).WithCipher(cipher).WithMaster(master)
	if _, err := tokens.MigrateLegacy(ctx); err != nil {
		t.Fatalf("migrate legacy: %v", err)
	}
	_, plain, err := tokens.Create(ctx, "mcp-limited", 1, false, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	res, err := tokens.Resolve(ctx, plain)
	if err != nil || res.Token == nil {
		t.Fatalf("resolve: %v", err)
	}
	tokenID := res.Token.ID

	keys := services.NewKeyService(database, logger)
	if _, err := keys.Create(ctx, "tvly-pool-1234567890abcdef", "pool", 1000); err != nil {
		t.Fatalf("create pool key: %v", err)
	}
	var upstreamCalls int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_id":"t","results":[]}`))
	}))
	t.Cleanup(upstream.Close)

	proxy := services.NewTavilyProxy(upstream.URL, 3*time.Second, keys, nil, nil, logger).WithProxyTokens(tokens)
	handler := NewHandler(Dependencies{
		MasterKey:   master,
		ProxyTokens: tokens,
		Proxy:       proxy,
		Stateless:   true,
		SessionTTL:  time.Minute,
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	session := connectMCPClient(t, server.URL, plain)
	defer session.Close()

	call := func() *mcp.CallToolResult {
		callCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res, err := session.CallTool(callCtx, &mcp.CallToolParams{
			Name:      "tavily-search",
			Arguments: map[string]any{"query": "hello"},
		})
		if err != nil {
			t.Fatalf("call tool: %v", err)
		}
		return res
	}

	if res := call(); res.IsError {
		t.Fatalf("first tool call should succeed, got error: %+v", res)
	}
	if res := call(); !res.IsError {
		t.Fatalf("second tool call should fail on quota, got success")
	}
	if got := atomic.LoadInt32(&upstreamCalls); got != 1 {
		t.Fatalf("upstream calls: got %d want 1 (quota must block before upstream)", got)
	}
	got, err := tokens.Get(ctx, tokenID)
	if err != nil {
		t.Fatalf("get token: %v", err)
	}
	if got.UsedTotal != 1 {
		t.Fatalf("token usage after MCP calls: got %d want 1", got.UsedTotal)
	}
}
