package uiam_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	uiam "code.zhenbei.tech/unilibs/iam-uiam/uiam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// stubUIAM 模拟 远端身份服务端的 /v1 认证面与 /admv1 管理面，覆盖 client/service 的
// 全部出网路径；访问令牌由测试 RSA 密钥签发（与 JWKS 桩配套）。
type stubUIAM struct {
	srv *httptest.Server
	key *rsaKey

	mu            sync.Mutex
	users         map[string]string // username → password
	permHits      int
	logoutHits    int
	resets        map[string]string // membership id → newPassword
	permBody      any               // 覆盖 /v1/user/permissions 响应体；nil = 服务端裸数组形态
	permStatus    int               // 非 0 时强制 /v1/user/permissions 返回该 HTTP 状态码
	importStatus  int               // 非 0 时强制 /admv1/users/batch 返回该 HTTP 状态码
	importBody    any               // 非 nil 时覆盖建号批量导入响应体（EXISTED/FAILED 条目等）
	batchHits     []string          // 建号端点实际命中的请求 path（契约护栏用）
	externalIndex map[string]string // external_id → membership id（模拟 远端身份服务端幂等键索引）
	lastLookupFil string            // 反查通道最近一次 filter 查询参数
	lastLookupTen string            // 反查通道最近一次 X-Tenant-Code 头
	mfaMode       bool              // 登录改返 requires_mfa 门（MFA 流程用例）
	mfaCode       string            // MFA 正确动态码
	mfaSeq        int               // 已签发 mfa_token 计数
	pendingMFA    map[string]bool   // 未消费的 mfa_token（一次性：验证对错都删）
	multiTenant   bool              // 登录改返 requires_tenant_selection 门（租户选择用例）
	selSeq        int               // 已签发 selection_token 计数
	pendingSel    map[string]bool   // 未消费的 selection_token（一次性）
}

func newStubUIAM(t *testing.T) *stubUIAM {
	t.Helper()
	s := &stubUIAM{
		key:           newRSAKey(t, "stub-kid"),
		users:         map[string]string{"13800138000": "old-pass"},
		resets:        map[string]string{},
		externalIndex: map[string]string{},
		pendingMFA:    map[string]bool{},
		pendingSel:    map[string]bool{},
	}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /v1/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Identifier string `json:"identifier"`
			Password   string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		pw, ok := s.users[req.Identifier]
		s.mu.Unlock()
		if !ok || pw != req.Password {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "AUTHENTICATION_FAILED"})
			return
		}
		if s.multiTenant { // 多租户歧义：暂不发 Token，下发一次性 selection_token + 候选租户
			s.mu.Lock()
			s.selSeq++
			tok := fmt.Sprintf("sel-tok-%d", s.selSeq)
			s.pendingSel[tok] = true
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{
				"requires_tenant_selection": true,
				"selection_token":           tok,
				"available_tenants": []map[string]any{
					{"id": "t-1", "code": "example", "name": "Example", "logo": ""},
					{"id": "t-2", "code": "example-b", "name": "Example B", "logo": ""},
				},
			})
			return
		}
		if s.mfaMode { // MFA 门：暂不发真实 Token，签发一次性 mfa_token
			s.mu.Lock()
			s.mfaSeq++
			tok := fmt.Sprintf("mfa-tok-%d", s.mfaSeq)
			s.pendingMFA[tok] = true
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"requires_mfa": true, "mfa_token": tok})
			return
		}
		claims := validClaims(time.Now(), map[string]any{
			"user_id": "m-" + req.Identifier,
			// sub/phone 按登录标识下发（真实 远端身份服务端令牌的 phone/sub 即本人标识；
			// 契约冒烟行 tck-* 用户的验签归属依赖按用户 claims）。
			"sub":   req.Identifier,
			"phone": req.Identifier,
		})
		writeJSON(w, 200, map[string]any{
			"access_token": s.key.signToken(t, claims),
			"expires_in":   3600,
			"user": map[string]any{
				"user_id": "m-" + req.Identifier, "username": req.Identifier,
				"phone": req.Identifier, "nickname": "桩用户", "tenant_code": "example",
			},
		})
	})

	mux.HandleFunc("POST /v1/auth/mfa/verify", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MFAToken string `json:"mfa_token"`
			Code     string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		// 典范 LocalAuthnService.verifyMfa 语义：mfa_token 一次性消费，验证对错都删（防重放）。
		s.mu.Lock()
		pending := s.pendingMFA[req.MFAToken]
		delete(s.pendingMFA, req.MFAToken)
		codeOK := req.Code == s.mfaCode
		s.mu.Unlock()
		if !pending {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "MFA challenge expired"})
			return
		}
		if !codeOK {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "MFA_CODE_INVALID"})
			return
		}
		claims := validClaims(time.Now(), map[string]any{"user_id": "m-13800138000"})
		writeJSON(w, 200, map[string]any{
			"access_token": s.key.signToken(t, claims),
			"expires_in":   3600,
			"user": map[string]any{
				"user_id": "m-13800138000", "username": "13800138000",
				"phone": "13800138000", "nickname": "桩用户", "tenant_code": "example",
			},
		})
	})

	mux.HandleFunc("POST /v1/login/select-tenant", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Identifier     string `json:"identifier"`
			Password       string `json:"password"`
			TenantCode     string `json:"tenant_code"`
			SpaceCode      string `json:"space_code"`
			SelectionToken string `json:"selection_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		if req.SelectionToken != "" {
			// 免密路径：token 一次性消费 + 必须携带 identifier（服务端强制）。
			pending := s.pendingSel[req.SelectionToken]
			delete(s.pendingSel, req.SelectionToken)
			s.mu.Unlock()
			if !pending || req.Identifier == "" || req.TenantCode == "" {
				writeJSON(w, 400, map[string]any{"code": 400, "message": "selectionToken 方式必须携带 identifier"})
				return
			}
		} else {
			s.mu.Unlock()
			// 完整重登路径：identifier + password。
			s.mu.Lock()
			pw, ok := s.users[req.Identifier]
			s.mu.Unlock()
			if !ok || pw != req.Password || req.TenantCode == "" {
				writeJSON(w, 401, map[string]any{"code": 401, "message": "AUTHENTICATION_FAILED"})
				return
			}
		}
		claims := validClaims(time.Now(), map[string]any{"user_id": "m-" + req.Identifier, "tenant_code": req.TenantCode})
		writeJSON(w, 200, map[string]any{
			"access_token": s.key.signToken(t, claims),
			"expires_in":   3600,
			"user": map[string]any{
				"user_id": "m-" + req.Identifier, "username": req.Identifier,
				"phone": req.Identifier, "nickname": "桩用户", "tenant_code": req.TenantCode,
			},
		})
	})

	mux.HandleFunc("POST /v1/logout", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.logoutHits++
		hits := s.logoutHits
		s.mu.Unlock()
		if hits > 1 { // 模拟令牌已被吊销：第二次登出 远端身份服务端返回 401，客户端应幂等成功
			writeJSON(w, 401, map[string]any{"code": 401, "message": "TOKEN_INVALID"})
			return
		}
		w.WriteHeader(200)
	})

	mux.HandleFunc("GET /v1/user/permissions", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.permHits++
		body := s.permBody
		status := s.permStatus
		s.mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "no bearer"})
			return
		}
		if status != 0 {
			writeJSON(w, status, map[string]any{"code": status, "message": "stub error"})
			return
		}
		if body != nil {
			writeJSON(w, 200, body)
			return
		}
		// 服务端权威契约：/v1/user/permissions
		// 返回裸数组；条目键 code。
		writeJSON(w, 200, []map[string]any{
			{
				"id": "perm-crm-read", "tenant_id": "t-example", "code": "crm:read",
				"name": "CRM 读", "type": "api", "category": "crm", "status": 1,
				"created_at": "2026-01-01T00:00:00",
			},
		})
	})

	mux.HandleFunc("POST /oidc/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" {
			writeJSON(w, 400, map[string]any{"code": 400, "message": "bad grant"})
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": "s2s-token", "expires_in": 3600})
	})

	mux.HandleFunc("POST /admv1/users/batch", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.batchHits = append(s.batchHits, r.URL.Path)
		s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer s2s-token" {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "s2s required"})
			return
		}
		s.mu.Lock()
		forced, override := s.importStatus, s.importBody
		s.mu.Unlock()
		if forced != 0 {
			writeJSON(w, forced, map[string]any{"code": forced, "message": "forced failure"})
			return
		}
		if override != nil {
			writeJSON(w, 200, override)
			return
		}
		var req struct {
			Users []struct {
				Username   string `json:"username"`
				ExternalID string `json:"external_id"`
				Password   string `json:"password"`
			} `json:"users"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		u := req.Users[0]
		s.mu.Lock()
		_, exists := s.users[u.Username]
		if !exists {
			s.users[u.Username] = u.Password
		}
		// 幂等键索引：external_id → membership uuid（反查通道按此命中）。
		s.externalIndex[u.ExternalID] = "m-" + u.Username
		s.mu.Unlock()
		if exists {
			writeJSON(w, 200, map[string]any{"items": []map[string]any{
				{"external_id": u.ExternalID, "status": "FAILED", "message": "用户名已占用"},
			}})
			return
		}
		writeJSON(w, 200, map[string]any{"items": []map[string]any{
			{"external_id": u.ExternalID, "status": "CREATED", "membership_id": "m-" + u.Username},
		}})
	})

	mux.HandleFunc("GET /admv1/users", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.lastLookupFil = r.URL.Query().Get("filter")
		s.lastLookupTen = r.Header.Get("X-Tenant-Code")
		ext, hit := strings.CutPrefix(s.lastLookupFil, "external_id==")
		membershipID := ""
		if hit {
			membershipID = s.externalIndex[ext]
		}
		s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer s2s-token" {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "s2s required"})
			return
		}
		if !hit {
			writeJSON(w, 400, map[string]any{"code": 400, "message": "Unknown filter selector"})
			return
		}
		// 镜像服务端权威契约：GET /admv1/users 返回分页信封
		// （条目键 id/username/external_id/...）。
		entry := func(mid string) map[string]any {
			return map[string]any{
				"id": mid, "tenant_id": "t-example", "username": "u-" + mid,
				"external_id": ext, "member_type": "EXTERNAL", "status": 1,
				"created_at": "2026-01-01T00:00:00",
			}
		}
		data := []map[string]any{}
		if membershipID != "" {
			data = append(data, entry(membershipID))
		}
		writeJSON(w, 200, map[string]any{
			"data":       data,
			"pagination": map[string]any{"total": len(data), "size": 20, "current": 1, "pages": 0},
		})
	})

	mux.HandleFunc("POST /admv1/users/{id}/reset-password", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s2s-token" {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "s2s required"})
			return
		}
		var req struct {
			NewPassword string `json:"new_password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		id := r.PathValue("id")
		s.resets[id] = req.NewPassword
		// membership id 形如 m-{username}：同步更新口令，模拟 远端身份服务端凭证生效。
		s.users[strings.TrimPrefix(id, "m-")] = req.NewPassword
		s.mu.Unlock()
		w.WriteHeader(200)
	})

	mux.HandleFunc("GET /oauth2/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, json.RawMessage(s.key.jwksJSON()))
	})

	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *stubUIAM) config() uiam.Config {
	return uiam.Config{
		BaseURL: s.srv.URL, TenantCode: "example",
		ClientID: "cid", ClientSecret: "cs",
		JWKSURL: s.srv.URL + "/oauth2/jwks.json",
	}
}

func newShadowStore(t *testing.T) *localiam.GormIdentityStore {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return localiam.NewGormIdentityStore(db)
}

func TestUIAMLoginVerifyPermissionCache(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	// 登录透传：令牌就是 远端身份服务端签发的 JWT；影子行按登录标识补建。
	if sess.Token == "" || !sess.ExpiresAt.After(time.Now()) {
		t.Fatalf("session = %+v", sess)
	}
	rec, err := svc.GetByIdentifier(ctx, "13800138000")
	if err != nil {
		t.Fatalf("shadow missing: %v", err)
	}
	if rec.ID == "" || rec.Attributes["uiam_user_id"] != "m-13800138000" {
		t.Fatalf("shadow = %+v", rec)
	}
	if rec.DisplayName != "桩用户" {
		t.Fatalf("shadow display name = %q", rec.DisplayName)
	}

	// 权限走 /v1/user/permissions，5 分钟缓存（二次验签不再出网）。
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(p.PermissionCodes) != 1 || p.PermissionCodes[0] != "crm:read" {
		t.Fatalf("codes = %v", p.PermissionCodes)
	}
	if p.SessionID != "jti-1" {
		t.Fatalf("session id = %q", p.SessionID)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify again: %v", err)
	}
	stub.mu.Lock()
	hits := stub.permHits
	stub.mu.Unlock()
	if hits != 1 {
		t.Fatalf("permission endpoint hits = %d, want 1 (cached)", hits)
	}
}

// 契约护栏：/v1/user/permissions 裸数组为空 → 空码集、不报错。
func TestUIAMPermissionsEnvelopeEmptyData(t *testing.T) {
	stub := newStubUIAM(t)
	stub.mu.Lock()
	stub.permBody = []map[string]any{}
	stub.mu.Unlock()
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	token := stub.key.signToken(t, validClaims(time.Now(), nil))
	p, err := svc.Verify(ctx, token)
	if err != nil {
		t.Fatalf("verify with empty data: %v", err)
	}
	if p.PermissionCodes == nil || len(p.PermissionCodes) != 0 {
		t.Fatalf("codes = %v, want empty (non-nil) set", p.PermissionCodes)
	}
	stub.mu.Lock()
	hits := stub.permHits
	stub.mu.Unlock()
	if hits != 1 {
		t.Fatalf("permission endpoint hits = %d, want 1", hits)
	}
}

// 契约护栏：permissions 走裸数组形态；
// 端点故障时 Verify 对失败 fail-closed,显式断言 403 而非放行。
func TestUIAMPermissionsFailureFailsClosed(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	// 权限端点 5xx：客户端归一 503,Verify fail-closed → 403。
	stub.mu.Lock()
	stub.permStatus = 500
	stub.mu.Unlock()
	token := stub.key.signToken(t, validClaims(time.Now(), nil))
	if _, err := svc.Verify(ctx, token); err == nil || api.StatusCode(err) != 403 {
		t.Fatalf("verify = %v, want 403 (fail-closed)", err)
	}
}

func TestUIAMVerifyClaimPrecedenceAndTenant(t *testing.T) {
	stub := newStubUIAM(t)
	svc, _ := uiam.NewService(stub.config(), newShadowStore(t))
	ctx := context.Background()

	// JWT 自带 permissions claim → 不查权限端点。
	token := stub.key.signToken(t, validClaims(time.Now(), map[string]any{"permissions": []string{"a:one", "a:two"}}))
	p, err := svc.Verify(ctx, token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(p.PermissionCodes) != 2 {
		t.Fatalf("claim codes = %v", p.PermissionCodes)
	}
	stub.mu.Lock()
	hits := stub.permHits
	stub.mu.Unlock()
	if hits != 0 {
		t.Fatalf("permission endpoint hits = %d, want 0 (claims win)", hits)
	}

	// 租户不符 → 403。
	token = stub.key.signToken(t, validClaims(time.Now(), map[string]any{"tenant_code": "other"}))
	if _, err := svc.Verify(ctx, token); err == nil || api.StatusCode(err) != 403 {
		t.Fatalf("wrong tenant = %v, want 403", err)
	}
	// 垃圾令牌 → 401。
	if _, err := svc.Verify(ctx, "garbage.token.here"); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("garbage token = %v, want 401", err)
	}
}

// 租户归属校验护栏：配置留空 → 构造期报错（静默关闭被堵死）；配置了租户时
// claim 缺失按归属不明 → 403；显式 InsecureSkipTenantCheck=true 保留旧行为
// （向后兼容逃生门）。典范语义：多企业缺行 fail-fast，不静默回退错租户。
func TestUIAMTenantCheckCannotBeSilentlyDisabled(t *testing.T) {
	stub := newStubUIAM(t)
	ctx := context.Background()

	// 1) TenantCode 留空且未显式声明 → 构造期报错。
	cfg := stub.config()
	cfg.TenantCode = ""
	if _, err := uiam.NewService(cfg, newShadowStore(t)); err == nil {
		t.Fatalf("empty tenant_code must fail at construction")
	}

	// 2) 配置了租户：token 无 tenant_code claim → 403（归属不明，与不符同罪）。
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	claimless := validClaims(time.Now(), nil)
	delete(claimless, "tenant_code")
	if _, err := svc.Verify(ctx, stub.key.signToken(t, claimless)); err == nil || api.StatusCode(err) != 403 {
		t.Fatalf("missing tenant claim = %v, want 403", err)
	}

	// 3) 逃生门：显式 InsecureSkipTenantCheck=true → 旧行为（无租户配置、不做校验）。
	cfg = stub.config()
	cfg.TenantCode = ""
	cfg.InsecureSkipTenantCheck = true
	svc2, err := uiam.NewService(cfg, newShadowStore(t))
	if err != nil {
		t.Fatalf("escape hatch service: %v", err)
	}
	if _, err := svc2.Verify(ctx, stub.key.signToken(t, validClaims(time.Now(), nil))); err != nil {
		t.Fatalf("escape hatch verify = %v, want pass", err)
	}
	if _, err := svc2.Verify(ctx, stub.key.signToken(t, claimless)); err != nil {
		t.Fatalf("escape hatch claimless verify = %v, want pass", err)
	}
}

// 角色治理护栏：uiam 模式角色在 远端身份服务端侧（码集来自 claim // /v1/user/permissions），
// 本地角色方法显式 501（ErrNotImplemented），与典范"无角色治理部署返回空集/
// 不支持不视为错误"的软依赖口径一致。
func TestUIAMRoleMethodsNotImplemented(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	if err := svc.AssignRoles(context.Background(), "some-id", []string{"teacher"}); err == nil || api.StatusCode(err) != 501 {
		t.Fatalf("uiam AssignRoles = %v, want 501", err)
	}
	if _, err := svc.ListRoleNames(context.Background(), "some-id"); err == nil || api.StatusCode(err) != 501 {
		t.Fatalf("uiam ListRoleNames = %v, want 501", err)
	}
	if _, err := svc.ExchangeSession(context.Background(), "openid-x"); err == nil || api.StatusCode(err) != 501 {
		t.Fatalf("uiam ExchangeSession = %v, want 501", err)
	}
}

// EnsureIdentity 在 uiam 模式恒 501：外部身份的建档与认证权威在 远端身份服务端侧，
// 本地影子目录不代建外部身份（与 ExchangeSession 同款口径）。
func TestUIAMEnsureIdentityNotImplemented(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	if _, err := svc.EnsureIdentity(context.Background(), &api.EnsureIdentityRequest{Identifier: "openid-x"}); err == nil || api.StatusCode(err) != 501 {
		t.Fatalf("uiam EnsureIdentity = %v, want 501", err)
	}
}

// MFA 二次验证门：login 返回 requires_mfa=true → 结构化 PendingError 承载
// 一次性 mfa_token（errors.As 取用，语义码 401 保留）→ VerifyMFA 错码 401、
// 正码得真实会话且影子行补建；mfa_token 重放 401（一次性消费，典范语义）。
func TestUIAMMFAGate(t *testing.T) {
	stub := newStubUIAM(t)
	stub.mu.Lock()
	stub.mfaMode = true
	stub.mfaCode = "123456"
	stub.mu.Unlock()
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	// 登录被 MFA 门拦截：PendingError + mfa_token；语义码 401。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingMFA || pending.MFAToken == "" {
		t.Fatalf("login = %v, want PendingError mfa_required with mfa_token", err)
	}
	if api.StatusCode(err) != 401 {
		t.Fatalf("pending code = %d, want 401", api.StatusCode(err))
	}
	// 门在影子补建之前：此刻影子行不存在。
	if _, err := svc.GetByIdentifier(ctx, "13800138000"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("shadow before mfa = %v, want not found", err)
	}

	// 错码 → 401（且 mfa_token 已被一次性消费）。
	if _, err := svc.VerifyMFA(ctx, pending.MFAToken, "000000"); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("wrong code = %v, want 401", err)
	}

	// 重新登录拿新挑战 → 正码换真实会话 + 影子行补建。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	if !errors.As(err, &pending) || pending.MFAToken == "" {
		t.Fatalf("re-login = %v, want fresh PendingError", err)
	}
	sess, err := svc.VerifyMFA(ctx, pending.MFAToken, "123456")
	if err != nil {
		t.Fatalf("verify mfa: %v", err)
	}
	if sess.Token == "" || !sess.ExpiresAt.After(time.Now()) {
		t.Fatalf("session = %+v", sess)
	}
	rec, err := svc.GetByIdentifier(ctx, "13800138000")
	if err != nil || rec.Attributes["uiam_user_id"] != "m-13800138000" {
		t.Fatalf("shadow after mfa = %+v err=%v, want created with uiam_user_id", rec, err)
	}

	// mfa_token 一次性：重放 → 401。
	if _, err := svc.VerifyMFA(ctx, pending.MFAToken, "123456"); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("replay = %v, want 401", err)
	}
}

// 多租户选择门：login 返回 requires_tenant_selection → PendingError 承载一次性
// selection_token 与候选租户 → SelectTenant 免密/重登两路径换目标租户会话；
// 免密缺 identifier → 400（远端身份服务端侧强制）。
func TestUIAMSelectTenantGate(t *testing.T) {
	stub := newStubUIAM(t)
	stub.mu.Lock()
	stub.multiTenant = true
	stub.mu.Unlock()
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection || pending.SelectionToken == "" {
		t.Fatalf("login = %v, want PendingError tenant_selection_required", err)
	}
	if api.StatusCode(err) != 409 {
		t.Fatalf("pending code = %d, want 409", api.StatusCode(err))
	}
	if len(pending.AvailableTenants) != 2 || pending.AvailableTenants[0].Code != "example" {
		t.Fatalf("tenants = %+v, want 2 candidates led by example", pending.AvailableTenants)
	}

	// 免密路径缺 identifier → 400（远端身份服务端侧强制，kit 透传裁决；该次尝试已消费
	// 该 selection_token——一次性语义，每次尝试都烧号）。
	_, err = svc.SelectTenant(ctx, &api.SelectTenantRequest{SelectionToken: pending.SelectionToken, TenantCode: "example"})
	if err == nil || api.StatusCode(err) != 400 {
		t.Fatalf("passwordless without identifier = %v, want 400", err)
	}

	// 重新登录拿新 selection_token → 免密路径成功：会话 + 影子行补建。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	if !errors.As(err, &pending) || pending.SelectionToken == "" {
		t.Fatalf("re-login for fresh token = %v, want PendingError", err)
	}
	sess, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "13800138000", TenantCode: "example", SelectionToken: pending.SelectionToken,
	})
	if err != nil {
		t.Fatalf("select tenant passwordless: %v", err)
	}
	if sess.Token == "" || !sess.ExpiresAt.After(time.Now()) {
		t.Fatalf("session = %+v", sess)
	}
	rec, err := svc.GetByIdentifier(ctx, "13800138000")
	if err != nil || rec.Attributes["uiam_user_id"] != "m-13800138000" {
		t.Fatalf("shadow = %+v err=%v, want created", rec, err)
	}

	// 重登路径：identifier + password + tenant_code（重新登录下发新 selection_token）。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "old-pass"})
	if !errors.As(err, &pending) || pending.SelectionToken == "" {
		t.Fatalf("re-login = %v, want fresh PendingError", err)
	}
	sess2, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "13800138000", Password: "old-pass", TenantCode: "example",
	})
	if err != nil {
		t.Fatalf("select tenant re-login: %v", err)
	}
	if sess2.Token == "" || !sess2.ExpiresAt.After(time.Now()) {
		t.Fatalf("session = %+v", sess2)
	}
}

func TestUIAMRegisterAndLogoutIdempotent(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	id, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "13900139000", Password: "secret6", DisplayName: "新学员",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if id.ID == "" {
		t.Fatalf("register id empty")
	}
	rec, err := svc.GetByIdentifier(ctx, "13900139000")
	if err != nil || rec.Attributes["uiam_user_id"] != "m-13900139000" {
		t.Fatalf("shadow after register = %+v err=%v", rec, err)
	}
	// 重名注册两分支（典范收敛语义）：既有行已关联 远端身份服务端→ 本地 409（不再依赖
	// 远端身份服务端 FAILED）；未关联（推送悬挂）→ 以既有 uuid 重推收敛返回原身份，
	// 见 TestUIAMRegisterPushFailureTolerated。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13900139000", Password: "secret6"}); err == nil || api.StatusCode(err) != 409 {
		t.Fatalf("duplicate register = %v, want 409 (linked row)", err)
	}

	// 登出幂等：远端身份服务端第二次返回 401，客户端仍视为成功。
	if err := svc.Logout(ctx, "some-legacy-token"); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if err := svc.Logout(ctx, "some-legacy-token"); err != nil {
		t.Fatalf("logout again: %v", err)
	}
}

// 写序反转护栏：远端身份服务端建号 500 → Register 仍成功且本地投影有行（推送失败仅告警）；
// 恢复后同 identifier 二次 Register → 以既有 uuid 重推收敛，返回原身份并回填
// uiam_user_id（悬挂自愈，不再恒 409 卡死）。
func TestUIAMRegisterPushFailureTolerated(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	stub.mu.Lock()
	stub.importStatus = 500
	stub.mu.Unlock()
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("register with uiam down = %v, want success (warn-only)", err)
	}
	rec, err := svc.GetByIdentifier(ctx, "13600136000")
	if err != nil || rec.ID != id.ID {
		t.Fatalf("shadow row = %+v err=%v, want created row id=%s", rec, err, id.ID)
	}
	if _, linked := rec.Attributes["uiam_user_id"]; linked {
		t.Fatalf("attributes = %v, want unlinked after failed push", rec.Attributes)
	}

	stub.mu.Lock()
	stub.importStatus = 0
	stub.mu.Unlock()
	again, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("re-register converge = %v, want success", err)
	}
	if again.ID != id.ID {
		t.Fatalf("converged id = %q, want original %q", again.ID, id.ID)
	}
	rec2, err := svc.GetByIdentifier(ctx, "13600136000")
	if err != nil || rec2.Attributes["uiam_user_id"] != "m-13600136000" {
		t.Fatalf("after converge = %+v err=%v, want backfilled uiam_user_id", rec2, err)
	}
}

// 推送条目状态护栏：EXISTED 视同成功并回填 membership_id；FAILED 仅告警，
// Register 仍成功（旧实现向上抛 409 的分叉语义已废）。
func TestUIAMRegisterPushItemStatuses(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	stub.mu.Lock()
	stub.importBody = map[string]any{"items": []map[string]any{
		{"external_id": "ext-1", "status": "EXISTED", "membership_id": "m-existed"},
	}}
	stub.mu.Unlock()
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13500135000", Password: "secret6"}); err != nil {
		t.Fatalf("register EXISTED = %v, want success", err)
	}
	rec, err := svc.GetByIdentifier(ctx, "13500135000")
	if err != nil || rec.Attributes["uiam_user_id"] != "m-existed" {
		t.Fatalf("after EXISTED = %+v err=%v, want backfill m-existed", rec, err)
	}

	stub.mu.Lock()
	stub.importBody = map[string]any{"items": []map[string]any{
		{"external_id": "ext-2", "status": "FAILED", "message": "用户名已占用"},
	}}
	stub.mu.Unlock()
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13400134000", Password: "secret6"}); err != nil {
		t.Fatalf("register with FAILED item = %v, want success (warn-only)", err)
	}
	rec2, err := svc.GetByIdentifier(ctx, "13400134000")
	if err != nil {
		t.Fatalf("row missing after FAILED push: %v", err)
	}
	if _, linked := rec2.Attributes["uiam_user_id"]; linked {
		t.Fatalf("attributes = %v, want unlinked after FAILED push", rec2.Attributes)
	}
}

// 建号端点契约护栏：Register 必须走规范形态 POST /admv1/users/batch
// （服务端建号批量端点；kit 直切规范形态，无回退探测）。
func TestUIAMRegisterUsesCanonicalBatchPath(t *testing.T) {
	stub := newStubUIAM(t)
	svc, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13300133000", Password: "secret6"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	stub.mu.Lock()
	paths := append([]string(nil), stub.batchHits...)
	stub.mu.Unlock()
	if len(paths) != 1 || paths[0] != "/admv1/users/batch" {
		t.Fatalf("batch paths = %v, want [/admv1/users/batch]", paths)
	}
}

// 反查回退路径护栏（此前零覆盖）：影子行缺 uiam_user_id 缓存 → 走规范形态
// GET /admv1/users?filter=external_id==<value> 反查（携带 X-Tenant-Code）→
// 命中后回写 Attributes["uiam_user_id"] 并继续管理面操作。
func TestUIAMResolveUIAMUserIDFallback(t *testing.T) {
	stub := newStubUIAM(t)
	store := newShadowStore(t)
	svc, err := uiam.NewService(stub.config(), store)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	// 直接种一条未关联 uiam_user_id 的影子行（模拟历史推送悬挂/他处建号），
	// 并在桩的幂等键索引里登记该 external_id（远端身份服务端侧已有此账号）。
	id := api.NewUUID()
	if err := store.Create(ctx, &api.Record{Identity: api.Identity{
		ID: id, Identifier: "13100131000", Status: api.StatusNormal, Attributes: map[string]any{},
	}}); err != nil {
		t.Fatalf("seed shadow row: %v", err)
	}
	stub.mu.Lock()
	stub.externalIndex[id] = "m-13100131000"
	stub.mu.Unlock()

	if err := svc.ResetPassword(ctx, id, "new-pass"); err != nil {
		t.Fatalf("reset with fallback lookup: %v", err)
	}
	stub.mu.Lock()
	filter, tenant := stub.lastLookupFil, stub.lastLookupTen
	stub.mu.Unlock()
	if filter != "external_id=="+id {
		t.Fatalf("filter = %q, want external_id==%s", filter, id)
	}
	if tenant != "example" {
		t.Fatalf("X-Tenant-Code = %q, want example", tenant)
	}
	rec, err := store.GetByIdentifier(ctx, "13100131000")
	if err != nil || rec.Attributes["uiam_user_id"] != "m-13100131000" {
		t.Fatalf("after fallback = %+v err=%v, want backfilled uiam_user_id", rec, err)
	}
	stub.mu.Lock()
	reset := stub.resets["m-13100131000"]
	stub.mu.Unlock()
	if reset != "new-pass" {
		t.Fatalf("reset = %q, want new-pass (membership from lookup)", reset)
	}
}

// 反查未命中护栏：影子行无缓存且 远端身份服务端侧无此 external_id → 空 data → 404
// （"查无此人可区分"，不回写缓存）。
func TestUIAMResolveUIAMUserIDNotFound(t *testing.T) {
	stub := newStubUIAM(t)
	store := newShadowStore(t)
	svc, err := uiam.NewService(stub.config(), store)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()

	id := api.NewUUID()
	if err := store.Create(ctx, &api.Record{Identity: api.Identity{
		ID: id, Identifier: "13000130000", Status: api.StatusNormal, Attributes: map[string]any{},
	}}); err != nil {
		t.Fatalf("seed shadow row: %v", err)
	}

	if err := svc.ResetPassword(ctx, id, "new-pass"); err == nil || api.StatusCode(err) != 404 {
		t.Fatalf("reset with unknown external_id = %v, want 404", err)
	}
	rec, err := store.GetByIdentifier(ctx, "13000130000")
	if err != nil {
		t.Fatalf("row missing: %v", err)
	}
	if _, linked := rec.Attributes["uiam_user_id"]; linked {
		t.Fatalf("attributes = %v, want no write-back on miss", rec.Attributes)
	}
}

func TestUIAMPasswordOps(t *testing.T) {
	stub := newStubUIAM(t)
	svc, _ := uiam.NewService(stub.config(), newShadowStore(t))
	ctx := context.Background()

	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13700137000", Password: "first-pass"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// 自助改密：旧密码错 → 401（由 远端身份服务端登录校验裁决）。
	if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: "wrong!", NewPassword: "second-pass"}); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("change wrong old = %v, want 401", err)
	}
	if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: "first-pass", NewPassword: "second-pass"}); err != nil {
		t.Fatalf("change: %v", err)
	}
	stub.mu.Lock()
	reset := stub.resets["m-13700137000"]
	stub.mu.Unlock()
	if reset != "second-pass" {
		t.Fatalf("reset calls = %v", reset)
	}
	// 新密码在 远端身份服务端侧生效。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13700137000", Password: "second-pass"}); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	// 管理面重置：走 S2S + reset-password。
	if err := svc.ResetPassword(ctx, id.ID, "admin-pass"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13700137000", Password: "admin-pass"}); err != nil {
		t.Fatalf("login after reset: %v", err)
	}
}
