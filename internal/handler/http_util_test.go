package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bkcarlos/goparts/apperror"
	gplogger "github.com/bkcarlos/goparts/logger"

	"vouch/internal/config"
	"vouch/internal/repository"
	"vouch/internal/service"
)

func TestHandleServiceErrMapping(t *testing.T) {
	logger, err := gplogger.New(gplogger.Config{Format: "text", Writer: io.Discard})
	if err != nil {
		t.Fatalf("logger.New: %v", err)
	}
	h := New(&config.Config{}, nil, logger)

	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
		wantMsg    string
	}{
		{
			name:       "invalid credentials",
			err:        service.ErrInvalidCredentials,
			wantStatus: http.StatusUnauthorized,
			wantCode:   "INVALID_CREDENTIALS",
			wantMsg:    "用户名或密码错误",
		},
		{
			name:       "custom validation message preserves sentinel identity",
			err:        apperror.New(service.ErrValidation.Code(), "密码长度不能少于 8 位"),
			wantStatus: http.StatusBadRequest,
			wantCode:   "VALIDATION_ERROR",
			wantMsg:    "密码长度不能少于 8 位",
		},
		{
			name:       "not found",
			err:        repository.ErrNotFound,
			wantStatus: http.StatusNotFound,
			wantCode:   "NOT_FOUND",
			wantMsg:    "资源不存在",
		},
		{
			name:       "conflict",
			err:        repository.ErrConflict,
			wantStatus: http.StatusConflict,
			wantCode:   "CONFLICT",
			wantMsg:    "数据已存在（唯一标识或规则冲突）",
		},
		{
			name:       "unclassified error does not leak internal details",
			err:        errors.New("pg: secret connection string failed"),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "INTERNAL_ERROR",
			wantMsg:    "服务器内部错误",
		},
		{
			name:       "context canceled treated as internal error",
			err:        context.Canceled,
			wantStatus: http.StatusInternalServerError,
			wantCode:   "INTERNAL_ERROR",
			wantMsg:    "服务器内部错误",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			h.handleServiceErr(rr, tc.err)
			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rr.Code, tc.wantStatus)
			}
			var payload struct {
				Error apiErrorBody `json:"error"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if payload.Error.Code != tc.wantCode || payload.Error.Message != tc.wantMsg {
				t.Fatalf("got (%q, %q), want (%q, %q)", payload.Error.Code, payload.Error.Message, tc.wantCode, tc.wantMsg)
			}
		})
	}
}
