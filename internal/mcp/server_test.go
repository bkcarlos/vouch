package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vouch/internal/model"
	"vouch/internal/service"
)

func TestMCPHTTPAuthAndProtocol(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authFn := func(_ context.Context, tok string) (*model.MCPAuthContext, error) {
		if tok == "valid-user-token" {
			return &model.MCPAuthContext{
				User:          &model.User{Username: "alice"},
				EffectiveRole: model.MCPRoleAdmin,
				TokenName:     "Google Antigravity",
			}, nil
		}
		return nil, service.ErrInvalidMCPToken
	}

	srv := NewServer(nil, logger,
		WithAuthFunc(authFn),
		WithResourceMetadataURL("https://auth.yourdomain.com/.well-known/oauth-protected-resource"),
	)

	t.Run("rejects missing or invalid bearer token with OAuth resource_metadata header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rr.Code)
		}
		www := rr.Header().Get("WWW-Authenticate")
		if !strings.Contains(www, `resource_metadata="https://auth.yourdomain.com/.well-known/oauth-protected-resource"`) {
			t.Fatalf("missing resource_metadata in WWW-Authenticate: %q", www)
		}

		req2 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req2.Header.Set("Authorization", "Bearer wrong-token")
		rr2 := httptest.NewRecorder()
		srv.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", rr2.Code)
		}
	})

	t.Run("initialize, tools/list, and prompts/get succeed", func(t *testing.T) {
		call := func(body string) (int, map[string]any) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer valid-user-token")
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			var out map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &out)
			return rr.Code, out
		}

		code, initResp := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
		if code != http.StatusOK {
			t.Fatalf("initialize status=%d", code)
		}
		res := initResp["result"].(map[string]any)
		if res["protocolVersion"] != "2025-03-26" {
			t.Fatalf("unexpected protocolVersion: %v", res["protocolVersion"])
		}

		notifCode, _ := call(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		if notifCode != http.StatusAccepted {
			t.Fatalf("notification status=%d, want 202", notifCode)
		}

		_, toolsResp := call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		tools := toolsResp["result"].(map[string]any)["tools"].([]any)
		if len(tools) != 26 {
			t.Fatalf("expected 26 MCP tools, got %d", len(tools))
		}
		toolNames := make(map[string]map[string]any, len(tools))
		for _, item := range tools {
			tm := item.(map[string]any)
			toolNames[tm["name"].(string)] = tm
		}
		for _, want := range []string{
			"delete_app",
			"rotate_app_oidc_secret",
			"get_oidc_info",
			"rotate_oidc_signing_key",
			"retire_oidc_signing_key",
		} {
			if _, ok := toolNames[want]; !ok {
				t.Fatalf("expected MCP tool %q to be registered", want)
			}
		}
		updateProps := toolNames["update_app"]["inputSchema"].(map[string]any)["properties"].(map[string]any)
		for _, field := range []string{
			"oidc_enabled",
			"client_id",
			"allowed_scopes",
			"grant_types",
			"token_endpoint_auth_method",
			"require_pkce",
			"id_token_ttl_seconds",
			"access_token_ttl_seconds",
			"refresh_token_ttl_seconds",
			"icon_url",
			"sort_order",
			"resource_uri",
			"resource_scopes",
			"resource_skip_consent",
		} {
			if _, ok := updateProps[field]; !ok {
				t.Fatalf("expected update_app inputSchema to include %q", field)
			}
		}
		createProps := toolNames["create_app"]["inputSchema"].(map[string]any)["properties"].(map[string]any)
		for _, field := range []string{"resource_uri", "resource_scopes", "resource_skip_consent"} {
			if _, ok := createProps[field]; !ok {
				t.Fatalf("expected create_app inputSchema to include %q", field)
			}
		}

		_, promptResp := call(`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"security-anomaly-audit","arguments":{"window_hours":"12"}}}`)
		msgs := promptResp["result"].(map[string]any)["messages"].([]any)
		if len(msgs) != 1 {
			t.Fatalf("expected 1 prompt message, got %d", len(msgs))
		}
	})

	t.Run("readonly mode caps all users to auditor (9 tools) and blocks mutating calls", func(t *testing.T) {
		roSrv := NewServer(nil, logger, WithAuthFunc(authFn), WithReadOnly(true))

		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", "Bearer valid-user-token")
		rr := httptest.NewRecorder()
		roSrv.ServeHTTP(rr, req)
		var listOut map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &listOut)
		tools := listOut["result"].(map[string]any)["tools"].([]any)
		if len(tools) != 9 {
			t.Fatalf("expected 9 read-only tools, got %d", len(tools))
		}

		req2 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_user","arguments":{"username":"alice"}}}`))
		req2.Header.Set("Authorization", "Bearer valid-user-token")
		rr2 := httptest.NewRecorder()
		roSrv.ServeHTTP(rr2, req2)
		var callOut map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &callOut)
		if callOut["result"].(map[string]any)["isError"] != true {
			t.Fatalf("expected mutating call to be blocked in read-only mode")
		}
	})
}

func TestMCPStdioTransport(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(nil, logger)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses (notification omitted), got %d: %s", len(lines), out.String())
	}
}

func TestMCPRoleBasedToolFilteringAndAuth(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	authFn := func(_ context.Context, tok string) (*model.MCPAuthContext, error) {
		switch tok {
		case "tok-auditor":
			return &model.MCPAuthContext{User: &model.User{Username: "sec"}, EffectiveRole: model.MCPRoleAuditor}, nil
		case "tok-operator":
			return &model.MCPAuthContext{User: &model.User{Username: "ops"}, EffectiveRole: model.MCPRoleOperator}, nil
		case "tok-admin":
			return &model.MCPAuthContext{User: &model.User{Username: "root"}, EffectiveRole: model.MCPRoleAdmin}, nil
		case "tok-noperm":
			return nil, service.ErrNoMCPPermission
		default:
			return nil, service.ErrInvalidMCPToken
		}
	}

	srv := NewServer(nil, logger, WithAuthFunc(authFn))

	call := func(tok, body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}

	code, _ := call("tok-noperm", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for no MCP permission, got %d", code)
	}

	for _, tc := range []struct {
		tok   string
		count int
	}{
		{"tok-auditor", 9},
		{"tok-operator", 15},
		{"tok-admin", 26},
	} {
		_, resp := call(tc.tok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		tools := resp["result"].(map[string]any)["tools"].([]any)
		if len(tools) != tc.count {
			t.Fatalf("%s: got %d tools, want %d", tc.tok, len(tools), tc.count)
		}
	}

	for _, deniedTool := range []string{"delete_user", "delete_app", "rotate_app_oidc_secret", "rotate_oidc_signing_key", "retire_oidc_signing_key"} {
		_, callResp := call("tok-operator", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+deniedTool+`","arguments":{}}}`)
		if callResp["result"].(map[string]any)["isError"] != true {
			t.Fatalf("expected operator calling %s to return isError=true", deniedTool)
		}
	}
}
