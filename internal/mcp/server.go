package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"vouch/internal/model"
	"vouch/internal/service"
)

const (
	defaultProtocolVersion = "2025-03-26"
	serverName             = "vouch"
	serverVersion          = "1.1.0"
	mcpUserAgent           = "vouch-mcp"
)

// AuthFunc authenticates a raw Bearer token and returns the caller's live MCPAuthContext.
type AuthFunc func(ctx context.Context, rawToken string) (*model.MCPAuthContext, error)

// Server exposes Vouch security analysis, account management, and permission management over MCP.
type Server struct {
	svc                 *service.Service
	logger              *slog.Logger
	resourceMetadataURL string
	readOnly            bool
	authFn              AuthFunc
	tools               []toolSpec
	toolMap             map[string]toolSpec
	prompts             []promptSpec
}

type Option func(*Server)

func WithResourceMetadataURL(url string) Option {
	return func(s *Server) { s.resourceMetadataURL = strings.TrimSpace(url) }
}

func WithReadOnly(ro bool) Option {
	return func(s *Server) { s.readOnly = ro }
}

func WithAuthFunc(fn AuthFunc) Option {
	return func(s *Server) { s.authFn = fn }
}

func NewServer(svc *service.Service, logger *slog.Logger, opts ...Option) *Server {
	s := &Server{
		svc:    svc,
		logger: logger,
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.authFn == nil && svc != nil {
		s.authFn = svc.AuthenticateMCPToken
	}
	s.registerTools()
	s.registerPrompts()
	return s
}

// ---------- JSON-RPC 2.0 wire types ----------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
}

type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type toolSpec struct {
	def          toolDef
	requiredRole string // auditor < operator < admin
	handler      func(ctx context.Context, authCtx *model.MCPAuthContext, args json.RawMessage, clientIP string) (any, error)
}

type promptArg struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

type promptDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Arguments   []promptArg `json:"arguments,omitempty"`
}

type promptSpec struct {
	def   promptDef
	build func(args map[string]string) string
}

func (s *Server) wwwAuthenticateHeader(errCode string) string {
	parts := []string{`Bearer realm="vouch-mcp"`}
	if s.resourceMetadataURL != "" {
		parts = append(parts, fmt.Sprintf(`resource_metadata="%s"`, s.resourceMetadataURL))
	}
	if errCode != "" {
		parts = append(parts, fmt.Sprintf(`error="%s"`, errCode))
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return parts[0] + ", " + strings.Join(parts[1:], ", ")
}

// ---------- Streamable HTTP Transport (/mcp) ----------

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.authFn == nil {
		http.NotFound(w, r)
		return
	}

	rawToken, ok := extractBearerToken(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", s.wwwAuthenticateHeader(""))
		writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{
			"error": map[string]string{
				"code":    "UNAUTHORIZED",
				"message": "authentication required; complete MCP OAuth login or pass a valid user Bearer token",
			},
		})
		return
	}

	authCtx, err := s.authenticate(r.Context(), rawToken)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrNoMCPPermission):
			writeHTTPJSON(w, http.StatusForbidden, map[string]any{
				"error": map[string]string{
					"code":    "FORBIDDEN",
					"message": "当前账号未获得 vouch-mcp 调用权限",
				},
			})
		case errors.Is(err, service.ErrUserDisabled):
			writeHTTPJSON(w, http.StatusForbidden, map[string]any{
				"error": map[string]string{
					"code":    "USER_DISABLED",
					"message": "当前账号已被禁用",
				},
			})
		default:
			w.Header().Set("WWW-Authenticate", s.wwwAuthenticateHeader("invalid_token"))
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{
				"error": map[string]string{
					"code":    "UNAUTHORIZED",
					"message": "invalid or expired MCP bearer token",
				},
			})
		}
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleHTTPPost(w, r, authCtx)
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) authenticate(ctx context.Context, rawToken string) (*model.MCPAuthContext, error) {
	if s.authFn == nil {
		return nil, service.ErrInvalidMCPToken
	}
	authCtx, err := s.authFn(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if s.readOnly {
		authCtx.EffectiveRole = service.MinMCPRole(authCtx.EffectiveRole, model.MCPRoleAuditor)
	}
	return authCtx, nil
}

func extractBearerToken(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

func (s *Server) handleHTTPPost(w http.ResponseWriter, r *http.Request, authCtx *model.MCPAuthContext) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeHTTPJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeHTTPJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC payload"},
		})
		return
	}

	resp, isNotification := s.handleMessage(r.Context(), authCtx, req, extractIP(r))
	if isNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeHTTPJSON(w, http.StatusOK, resp)
}

// ---------- Stdio Transport (`vouch mcp`) ----------

func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	role := model.MCPRoleAdmin
	if s.readOnly {
		role = model.MCPRoleAuditor
	}
	stdioAuth := &model.MCPAuthContext{
		User:          &model.User{Username: "mcp-stdio"},
		EffectiveRole: role,
		TokenName:     "stdio",
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}

		resp, isNotification := s.handleMessage(ctx, stdioAuth, req, "127.0.0.1")
		if isNotification {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// ---------- Core MCP Method Dispatch ----------

func roleAllows(effectiveRole, requiredRole string) bool {
	return service.MCPRoleRank(effectiveRole) >= service.MCPRoleRank(requiredRole)
}

func (s *Server) handleMessage(ctx context.Context, authCtx *model.MCPAuthContext, req rpcRequest, clientIP string) (rpcResponse, bool) {
	isNotif := len(req.ID) == 0 || string(req.ID) == "null"

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "unsupported jsonrpc version"},
		}, false
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		proto := defaultProtocolVersion
		if params.ProtocolVersion == "2024-11-05" || params.ProtocolVersion == "2025-03-26" || params.ProtocolVersion == "2025-06-18" {
			proto = params.ProtocolVersion
		}
		actorName := "mcp"
		if authCtx != nil && authCtx.User != nil {
			actorName = authCtx.User.Username
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools":   map[string]any{"listChanged": false},
					"prompts": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]string{
					"name":    serverName,
					"version": serverVersion,
				},
				"instructions": fmt.Sprintf("Vouch 统一认证中心 MCP 服务（当前认证身份: %s，生效权限角色: %s）。支持安全异常分析、账号管理与应用权限管理；所有操作均按角色鉴权并写入审计日志。", actorName, authCtx.EffectiveRole),
			},
		}, false

	case "notifications/initialized", "notifications/cancelled":
		return rpcResponse{}, true

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, false

	case "tools/list":
		defs := make([]toolDef, 0, len(s.tools))
		for _, t := range s.tools {
			if !roleAllows(authCtx.EffectiveRole, t.requiredRole) {
				continue
			}
			defs = append(defs, t.def)
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": defs},
		}, false

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
			}, false
		}
		spec, ok := s.toolMap[params.Name]
		if !ok {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)},
			}, false
		}
		if !roleAllows(authCtx.EffectiveRole, spec.requiredRole) {
			return toolErrorResp(req.ID, fmt.Errorf("权限不足：工具 %q 需要 %s 角色，当前生效角色为 %s", params.Name, spec.requiredRole, authCtx.EffectiveRole))
		}

		args := params.Arguments
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		out, err := spec.handler(ctx, authCtx, args, clientIP)
		if err != nil {
			return toolErrorResp(req.ID, err)
		}
		pretty, _ := json.MarshalIndent(out, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{
					{"type": "text", "text": string(pretty)},
				},
				"isError": false,
			},
		}, false

	case "prompts/list":
		defs := make([]promptDef, 0, len(s.prompts))
		for _, p := range s.prompts {
			defs = append(defs, p.def)
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"prompts": defs},
		}, false

	case "prompts/get":
		var params struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid prompts/get params"},
			}, false
		}
		for _, p := range s.prompts {
			if p.def.Name == params.Name {
				text := p.build(params.Arguments)
				return rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result: map[string]any{
						"description": p.def.Description,
						"messages": []map[string]any{
							{
								"role": "user",
								"content": map[string]string{
									"type": "text",
									"text": text,
								},
							},
						},
					},
				}, false
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown prompt: %s", params.Name)},
		}, false

	default:
		if isNotif {
			return rpcResponse{}, true
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, false
	}
}

func toolErrorResp(id json.RawMessage, err error) (rpcResponse, bool) {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]string{
				{"type": "text", "text": err.Error()},
			},
			"isError": true,
		},
	}, false
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
