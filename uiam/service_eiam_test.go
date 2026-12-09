package uiam_test

// EIAM 批次五（uiam 端补齐）测试：stubEIAM 模拟 /admv1 管理面与机器令牌面，
// 响应体镜像服务端 wire 契约（成员/组织/应用/应用密钥/候选租户响应与
// agent 登记行形状）。覆盖：租户治理 501、单租户寻址限定、成员面
//（EnsureMember 影子/batch-import、suspend/activate、ListMembers 映射）、
// ListTenantOptions、SwitchTenant、标识影子、机器面（Register/Rotate/Status/
// LoginMachine claims 分流）、Agent 登记/状态端点、组织面（Create/Update/
// Move/Delete/List 拍平、成员挂载 501 文档化）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	uiam "code.zhenbei.tech/unilibs/iam-uiam/uiam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// stubEIAM 是批次五新端点的独立桩（与既有 stubUIAM 互不干扰——本文件不改动
// 既有测试文件）。
type stubEIAM struct {
	srv *httptest.Server
	key *rsaKey

	mu          sync.Mutex
	hits        map[string]int // "users_suspend:uuid" 等端点计数
	imported    []string       // batch-import 命中的 external_id
	orgs        map[string]map[string]any
	agents      map[string]map[string]any // aic → agent 字段
	appSecrets  map[string]string         // clientID → secret
	badS2S      bool
	seq         int32                     // uuid 发号（atomic，见 uuid 闭包注释）
	memberships map[string]string         // external_id → membership uuid（batch 幂等）
	m2mExtra    map[string]map[string]any // clientID → 附加 M2M claims（tier 用例）
	badTree     bool                      // 组织树端点强制 500（评审修复 3 反例）
}

func newStubEIAM(t *testing.T) *stubEIAM {
	t.Helper()
	s := &stubEIAM{
		key:         newRSAKey(t, "stub-kid"),
		hits:        map[string]int{},
		orgs:        map[string]map[string]any{},
		agents:      map[string]map[string]any{},
		appSecrets:  map[string]string{"ci-bot": "s3cr3t"},
		memberships: map[string]string{},
		m2mExtra:    map[string]map[string]any{},
	}
	mux := http.NewServeMux()

	requireMachine := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") == "" || r.Header.Get("X-Tenant-Code") != "example" {
			writeJSON(w, 401, map[string]any{"code": 401, "message": "UNAUTHORIZED"})
			return false
		}
		return true
	}
	// uuid 无锁递增（atomic）：部分调用点已持有 s.mu，加锁会自锁。
	uuid := func(prefix string) string {
		n := atomic.AddInt32(&s.seq, 1)
		return fmt.Sprintf("%s-uuid-%d", prefix, n)
	}

	mux.HandleFunc("GET /oauth2/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, json.RawMessage(s.key.jwksJSON()))
	})

	// S2S 与机器令牌换发共用 /oidc/token（client_credentials）。
	mux.HandleFunc("POST /oidc/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		cid, secret := r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		if cid == "cid" && secret == "cs" && !s.badS2S {
			writeJSON(w, 200, map[string]any{"access_token": "s2s-token", "expires_in": 3600})
			return
		}
		if want, ok := s.appSecrets[cid]; ok && secret == want {
			// M2M 令牌：RSA 签发（Verify 走 JWKS 验签）。
			claims := map[string]any{
				"sub": cid, "client_id": cid, "jti": "jti-" + cid,
				"principal_type": "machine", "tenant_code": "example",
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
			}
			for k, v := range s.m2mExtra[cid] {
				claims[k] = v
			}
			writeJSON(w, 200, map[string]any{
				"access_token": s.key.signToken(t, claims), "expires_in": 3600})
			return
		}
		writeJSON(w, 401, map[string]any{"code": 401, "message": "INVALID_CLIENT"})
	})

	// ---- /admv1/users ----
	mux.HandleFunc("POST /admv1/users/batch", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		var req struct {
			Users []struct {
				ExternalID string `json:"external_id"`
			} `json:"users"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		for _, u := range req.Users {
			s.imported = append(s.imported, u.ExternalID)
			if _, ok := s.memberships[u.ExternalID]; !ok {
				s.memberships[u.ExternalID] = uuid("m")
			}
		}
		items := []map[string]any{}
		for _, u := range req.Users {
			// external_id 幂等：重复推送返回同一 membership uuid（远端身份服务端权威语义）。
			items = append(items, map[string]any{"external_id": u.ExternalID,
				"membership_id": s.memberships[u.ExternalID], "status": "CREATED"})
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"items": items})
	})
	mux.HandleFunc("GET /admv1/users", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		// 成员条目形状（status *int、member_type 大写、external_id）。
		writeJSON(w, 200, map[string]any{
			"data": []map[string]any{{
				"id": "m-uuid-1", "username": "frank", "display_name": "Frank",
				"member_type": "STANDARD", "status": 1, "external_id": "ext-frank",
			}},
			"pagination": map[string]any{"total": 1, "size": 20, "current": 1, "pages": 1},
		})
	})
	mux.HandleFunc("POST /admv1/users/{id}/suspend", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.hit("users_suspend:" + r.PathValue("id"))
		writeJSON(w, 200, true)
	})
	mux.HandleFunc("POST /admv1/users/{id}/activate", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.hit("users_activate:" + r.PathValue("id"))
		writeJSON(w, 200, true)
	})

	// 用户权限面（Verify 无 permissions claim 时兜底查询；裸数组形态）。
	mux.HandleFunc("GET /v1/user/permissions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, []any{})
	})

	// ---- 认证面扩展 ----
	mux.HandleFunc("GET /v1/auth/available-tenants", func(w http.ResponseWriter, r *http.Request) {
		// 候选租户响应形状。
		writeJSON(w, 200, map[string]any{
			"identifier": r.URL.Query().Get("identifier"),
			"tenants": []map[string]any{
				{"id": "t1", "code": "example", "name": "Example", "logo": ""},
				{"id": "t2", "code": "beta", "name": "Beta", "logo": ""},
			}, "count": 2,
		})
	})
	mux.HandleFunc("POST /v1/token/switch-tenant", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			TargetTenantCode string `json:"target_tenant_code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.TargetTenantCode != "example" {
			writeJSON(w, 403, map[string]any{"code": 403, "message": "FORBIDDEN"})
			return
		}
		claims := map[string]any{
			"sub": "13800138000", "phone": "13800138000", "user_id": "m-uuid-1",
			"tenant_code": "example", "tier": "tenant",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		}
		writeJSON(w, 200, map[string]any{
			"access_token": s.key.signToken(t, claims), "expires_in": 3600,
			"requires_tenant_selection": false, "requires_mfa": false,
			"user": map[string]any{"user_id": "m-uuid-1", "username": "13800138000",
				"phone": "13800138000", "nickname": "桩用户"},
		})
	})

	// ---- /admv1/applications ----
	mux.HandleFunc("POST /admv1/applications", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		var req struct {
			Code       string   `json:"code"`
			Name       string   `json:"name"`
			AppType    string   `json:"app_type"`
			GrantTypes []string `json:"grant_types"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.AppType != "SERVICE" || len(req.GrantTypes) != 1 || req.GrantTypes[0] != "client_credentials" {
			writeJSON(w, 400, map[string]any{"code": 400, "message": "BAD_APP_SHAPE"})
			return
		}
		if req.Code == "dup-bot" {
			writeJSON(w, 409, map[string]any{"code": 409, "message": "CODE_CONFLICT"})
			return
		}
		s.appSecrets[req.Code] = "secret-" + req.Code
		// 应用密钥响应形状（secret 仅创建/轮换时返回一次）。
		writeJSON(w, 200, map[string]any{
			"id": uuid("app"), "client_id": req.Code, "name": req.Name,
			"client_secret": s.appSecrets[req.Code], "secret_exposed_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("GET /admv1/applications", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		if !strings.Contains(r.URL.Query().Get("filter"), "client_id==") {
			writeJSON(w, 400, map[string]any{"code": 400, "message": "BAD_FILTER"})
			return
		}
		// 应用列表条目形状子集。
		writeJSON(w, 200, map[string]any{
			"data":       []map[string]any{{"id": "app-lookup-uuid", "client_id": "ci-bot", "status": "1"}},
			"pagination": map[string]any{"total": 1, "size": 1, "current": 1, "pages": 1},
		})
	})
	mux.HandleFunc("POST /admv1/applications/{id}/reset-secret", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.hit("app_reset:" + r.PathValue("id"))
		writeJSON(w, 200, map[string]any{
			"id": r.PathValue("id"), "client_id": "ci-bot", "client_secret": "rotated-secret",
			"secret_exposed_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("POST /admv1/applications/{id}/suspend", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.hit("app_suspend:" + r.PathValue("id"))
		writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "client_id": "ci-bot", "status": "0"})
	})
	mux.HandleFunc("POST /admv1/applications/{id}/activate", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.hit("app_activate:" + r.PathValue("id"))
		writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "client_id": "ci-bot", "status": "1"})
	})

	// ---- /admv1/agent-identities（登记行 wire 形状，大写常量）----
	registerAgent := func(aic, appUUID, status string) map[string]any {
		return map[string]any{
			"id": uuid("ag"), "aic": aic, "aic_type": "ONTOLOGY",
			"aic_status": status, "application_id": appUUID, "source": "MANUAL",
			"registered_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z",
			"updated_at": "2026-01-01T00:00:00Z",
		}
	}
	mux.HandleFunc("POST /admv1/agent-identities", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		var req struct {
			AIC           string `json:"aic"`
			ApplicationID string `json:"applicationId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ApplicationID != "app-uuid-1" {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "APP_NOT_FOUND"})
			return
		}
		s.mu.Lock()
		if _, exists := s.agents[req.AIC]; exists {
			s.mu.Unlock()
			writeJSON(w, 409, map[string]any{"code": 409, "message": "AIC_CONFLICT"})
			return
		}
		agent := registerAgent(req.AIC, req.ApplicationID, "REGISTERED")
		s.agents[req.AIC] = agent
		s.mu.Unlock()
		s.hit("agent_register")
		writeJSON(w, 200, agent)
	})
	mux.HandleFunc("GET /admv1/agent-identities/aic/{aic}", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.mu.Lock()
		agent, ok := s.agents[r.PathValue("aic")]
		s.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "AIC_NOT_FOUND"})
			return
		}
		writeJSON(w, 200, agent)
	})
	mux.HandleFunc("POST /admv1/agent-identities/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		action := r.PathValue("action")
		if action != "suspend" && action != "resume" && action != "revoke" {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "NO_SUCH_ACTION"})
			return
		}
		s.mu.Lock()
		var found map[string]any
		for aic, a := range s.agents {
			if a["id"] == r.PathValue("id") {
				status := map[string]string{"suspend": "SUSPENDED", "resume": "REGISTERED", "revoke": "REVOKED"}[action]
				a["aic_status"] = status
				found = a
				_ = aic
				break
			}
		}
		s.mu.Unlock()
		if found == nil {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "AIC_NOT_FOUND"})
			return
		}
		s.hit("agent_" + action)
		writeJSON(w, 200, found)
	})

	// ---- /admv1/organizations ----
	mux.HandleFunc("POST /admv1/organizations", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		var req struct {
			Name string `json:"name"`
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		org := map[string]any{
			// 组织响应形状（status *int、parent_id 空 = 根）。
			"id": uuid("org"), "parent_id": "", "code": req.Code, "name": req.Name,
			"sort_order": 1, "status": 1, "type": "COMPANY",
			"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
		}
		s.mu.Lock()
		s.orgs[org["id"].(string)] = org
		s.mu.Unlock()
		s.hit("org_create")
		writeJSON(w, 200, org)
	})
	mux.HandleFunc("PUT /admv1/organizations/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.mu.Lock()
		org, ok := s.orgs[r.PathValue("id")]
		if ok {
			var req struct {
				Name   string `json:"name"`
				Status *int   `json:"status"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Name != "" {
				org["name"] = req.Name
			}
			if req.Status != nil {
				org["status"] = *req.Status
			}
		}
		s.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "ORG_NOT_FOUND"})
			return
		}
		s.hit("org_update")
		writeJSON(w, 200, org)
	})
	mux.HandleFunc("GET /admv1/organizations/tree", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		if s.badTree {
			writeJSON(w, 500, map[string]any{"code": 500, "message": "boom"})
			return
		}
		s.mu.Lock()
		rootID, childID := "tree-root-1", "tree-child-1"
		s.orgs[rootID] = map[string]any{"id": rootID, "name": "总部", "code": "hq", "parent_id": "", "sort_order": 1, "status": 1}
		s.orgs[childID] = map[string]any{"id": childID, "name": "研发部", "code": "rd", "parent_id": rootID, "sort_order": 2, "status": 1}
		// 状态感知：新建/移动的组织按 s.orgs 平铺为根级节点（移动语义由
		// parent_id 承载，测试断言用）。
		extra := []map[string]any{}
		for _, org := range s.orgs {
			if org["id"] == rootID || org["id"] == childID {
				continue
			}
			extra = append(extra, map[string]any{"id": org["id"], "name": org["name"],
				"code": org["code"], "parent_id": org["parent_id"], "sort_order": 1,
				"status": 1, "children": []map[string]any{}})
		}
		s.mu.Unlock()
		// OrganizationTreeNode 裸数组（非分页信封）。
		tree := []map[string]any{{
			"id": rootID, "name": "总部", "code": "hq", "parent_id": "", "sort_order": 1, "status": 1,
			"children": []map[string]any{{
				"id": childID, "name": "研发部", "code": "rd", "parent_id": rootID, "sort_order": 2, "status": 1,
				"children": []map[string]any{},
			}},
		}}
		tree = append(tree, extra...)
		writeJSON(w, 200, tree)
	})
	mux.HandleFunc("POST /admv1/organizations/{childId}/move", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		var req struct {
			TargetParentID string `json:"targetParentId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		if org, ok := s.orgs[r.PathValue("childId")]; ok {
			org["parent_id"] = req.TargetParentID
		}
		s.mu.Unlock()
		s.hit("org_move:" + r.PathValue("childId"))
		writeJSON(w, 200, true)
	})
	mux.HandleFunc("DELETE /admv1/organizations/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireMachine(w, r) {
			return
		}
		s.mu.Lock()
		_, ok := s.orgs[r.PathValue("id")]
		delete(s.orgs, r.PathValue("id"))
		s.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]any{"code": 404, "message": "ORG_NOT_FOUND"})
			return
		}
		s.hit("org_delete")
		writeJSON(w, 200, true)
	})

	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubEIAM) hit(key string) {
	s.mu.Lock()
	s.hits[key]++
	s.mu.Unlock()
}

func (s *stubEIAM) hitsOf(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[key]
}

func (s *stubEIAM) config() uiam.Config {
	return uiam.Config{
		BaseURL: s.srv.URL, TenantCode: "example",
		ClientID: "cid", ClientSecret: "cs",
		JWKSURL: s.srv.URL + "/oauth2/jwks.json",
	}
}

// newEIAMShadowDB 建批次五影子库（身份四表 + 标识/机器/成员/pending）。
func newEIAMShadowDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{},
		&localiam.LoginFailureModel{}, &localiam.IdentifierModel{}, &localiam.MachineModel{}, &localiam.AgentModel{},
		&localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newEIAMService 构造装配了三影子 store 的 uiam Service。
func newEIAMService(t *testing.T, s *stubEIAM) (api.Service, *gorm.DB) {
	t.Helper()
	db := newEIAMShadowDB(t)
	svc, err := uiam.NewService(s.config(), localiam.NewGormIdentityStore(db),
		uiam.WithShadowStores(
			localiam.NewGormIdentifierStore(db),
			localiam.NewGormMachineStore(db),
			localiam.NewGormMemberStore(db)))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc, db
}

func eiamStatus(err error) int { return api.StatusCode(err) }

// TestUIAMTenantGovernanceNotImplemented 租户治理四方法恒 501（/sysv1 系统
// 凭据面不可达，§5）。
func TestUIAMTenantGovernanceNotImplemented(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "x"}); eiamStatus(err) != 501 {
		t.Fatalf("CreateTenant = %v, want 501", err)
	}
	if _, err := e.GetTenant(ctx, "x"); eiamStatus(err) != 501 {
		t.Fatalf("GetTenant = %v, want 501", err)
	}
	if _, err := e.ListTenants(ctx); eiamStatus(err) != 501 {
		t.Fatalf("ListTenants = %v, want 501", err)
	}
	if err := e.SetTenantStatus(ctx, "x", api.TenantStatusEnabled); eiamStatus(err) != 501 {
		t.Fatalf("SetTenantStatus = %v, want 501", err)
	}
	// 数据范围 501（角色治理权威在 远端身份服务端）。
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: api.DataScopeAll}); eiamStatus(err) != 501 {
		t.Fatalf("SetRoleScope = %v, want 501", err)
	}
	if _, err := e.GetRoleScope(ctx, "r"); eiamStatus(err) != 501 {
		t.Fatalf("GetRoleScope = %v, want 501", err)
	}
}

// TestUIAMTenantBoundEnforcement 单租户寻址限定：tenantCode != 配置租户 → 400。
func TestUIAMTenantBoundEnforcement(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)
	o := svc.(api.OrgService)

	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "u", TenantCode: "other"}); eiamStatus(err) != 400 {
		t.Fatalf("EnsureMember cross-tenant = %v, want 400", err)
	}
	if err := e.SetMemberStatus(ctx, "id", "other", api.MemberStatusDisabled); eiamStatus(err) != 400 {
		t.Fatalf("SetMemberStatus cross-tenant = %v, want 400", err)
	}
	if _, err := e.ListMembers(ctx, "other", 1, 20); eiamStatus(err) != 400 {
		t.Fatalf("ListMembers cross-tenant = %v, want 400", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "other", Name: "X"}); eiamStatus(err) != 400 {
		t.Fatalf("CreateOrg cross-tenant = %v, want 400", err)
	}
	if _, err := o.ListOrgs(ctx, "other"); eiamStatus(err) != 400 {
		t.Fatalf("ListOrgs cross-tenant = %v, want 400", err)
	}
}

// TestUIAMEnsureMember 建档+挂租户：影子身份（external_id 推送）、membership
// 影子 active、Identifiers 同批挂影子目录、幂等重跑。
func TestUIAMEnsureMember(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, db := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: "frank", TenantCode: "example", DisplayName: "Frank",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13811112222"}},
	})
	if err != nil {
		t.Fatalf("ensure member: %v", err)
	}
	if m.TenantCode != "example" || m.Status != api.MemberStatusActive || m.IdentityID == "" {
		t.Fatalf("member = %+v", m)
	}
	// 推送 external_id = 影子身份 uuid；回填 uiam_user_id。
	rec, err := localiam.NewGormIdentityStore(db).GetByIdentifier(ctx, "frank")
	if err != nil {
		t.Fatalf("shadow identity: %v", err)
	}
	if len(stub.imported) != 1 || stub.imported[0] != rec.ID {
		t.Fatalf("imported external_id = %v, want [%s]", stub.imported, rec.ID)
	}
	if rec.Attributes["uiam_user_id"] == "" {
		t.Fatalf("uiam_user_id not backfilled: %+v", rec.Attributes)
	}
	// 标识影子 + membership 影子。
	idents, err := e.ListIdentifiers(ctx, rec.ID)
	if err != nil || len(idents) != 1 {
		t.Fatalf("identifiers = %+v, %v", idents, err)
	}
	// 幂等重跑不重复推送失败（batch-import 幂等键 external_id）。
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "frank", TenantCode: "example"}); err != nil {
		t.Fatalf("re-ensure: %v", err)
	}
	if len(stub.imported) != 2 {
		t.Fatalf("re-push count = %d, want 2 (幂等键在 远端身份服务端侧)", len(stub.imported))
	}
}

// TestUIAMEnsureMemberWithoutShadowStores 影子缺席 → 501（不静默降级）。
func TestUIAMEnsureMemberWithoutShadowStores(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	concrete, err := uiam.NewService(stub.config(), newShadowStore(t))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	var svc api.Service = concrete
	e := svc.(api.EIAMService)
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "u", TenantCode: "example"}); eiamStatus(err) != 501 {
		t.Fatalf("EnsureMember without shadows = %v, want 501", err)
	}
	if err := e.SetMemberStatus(ctx, "id", "example", api.MemberStatusDisabled); eiamStatus(err) != 501 {
		t.Fatalf("SetMemberStatus without shadows = %v, want 501", err)
	}
	if err := e.LinkIdentifier(ctx, "id", api.Identifier{Type: "email", Value: "x"}); eiamStatus(err) != 501 {
		t.Fatalf("LinkIdentifier without shadows = %v, want 501", err)
	}
	if _, err := e.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "b"}); eiamStatus(err) != 501 {
		t.Fatalf("RegisterMachine without shadows = %v, want 501", err)
	}
}

// TestUIAMSetMemberStatus 停用/启用：membership uuid 解析（影子缓存）→ 端点
// 命中 → 影子行状态同步。
func TestUIAMSetMemberStatus(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, db := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "gina", TenantCode: "example"})
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	rec, _ := localiam.NewGormIdentityStore(db).GetByIdentifier(ctx, "gina")
	mid := rec.Attributes["uiam_user_id"].(string)

	if err := e.SetMemberStatus(ctx, m.IdentityID, "example", api.MemberStatusDisabled); err != nil {
		t.Fatalf("suspend member: %v", err)
	}
	if stub.hitsOf("users_suspend:"+mid) != 1 {
		t.Fatalf("suspend endpoint hits = %d (mid=%s)", stub.hitsOf("users_suspend:"+mid), mid)
	}
	got, _ := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "gina", TenantCode: "example"})
	if got.Status != api.MemberStatusDisabled {
		t.Fatalf("shadow status = %s, want disabled（Upsert 不覆写状态）", got.Status)
	}
	if err := e.SetMemberStatus(ctx, m.IdentityID, "example", api.MemberStatusActive); err != nil {
		t.Fatalf("activate member: %v", err)
	}
	if stub.hitsOf("users_activate:"+mid) != 1 {
		t.Fatalf("activate endpoint hits = %d", stub.hitsOf("users_activate:"+mid))
	}
}

// TestUIAMListMembers UserDetailResp → Member 映射（status Int/member_type 大写）。
func TestUIAMListMembers(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	page, err := e.ListMembers(ctx, "example", 1, 20)
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	if len(page.Members) != 1 {
		t.Fatalf("members = %+v", page.Members)
	}
	m := page.Members[0]
	if m.IdentityID != "ext-frank" || m.Status != api.MemberStatusActive || m.MemberType != api.MemberTypeStandard {
		t.Fatalf("mapped member = %+v", m)
	}
	if page.Page.Total != 1 {
		t.Fatalf("pagination = %+v", page.Page)
	}
}

// TestUIAMListTenantOptions AvailableTenantsResp → TenantRef。
func TestUIAMListTenantOptions(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	refs, err := e.ListTenantOptions(ctx, "13800138000")
	if err != nil || len(refs) != 2 || refs[0].Code != "example" || refs[1].Name != "Beta" {
		t.Fatalf("tenant options = %+v, %v", refs, err)
	}
}

// TestUIAMSwitchTenant 换目标租户令牌（目标 = 配置租户；远端身份服务端作废旧 token）。
func TestUIAMSwitchTenant(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	sess, err := e.SwitchTenant(ctx, "old-token", "example")
	if err != nil {
		t.Fatalf("switch tenant: %v", err)
	}
	if sess.Token == "" || sess.Principal.Identifier != "13800138000" {
		t.Fatalf("switched session = %+v", sess.Principal)
	}
	// 目标 ≠ 配置租户 → 400（单租户绑定）。
	if _, err := e.SwitchTenant(ctx, "old-token", "beta"); eiamStatus(err) != 400 {
		t.Fatalf("cross-tenant switch = %v, want 400", err)
	}
}

// TestUIAMLoginMachine 机器令牌换发 + Verify 的 M2M claims 分流（principal_type
// 一票判别、ID=Identifier=client_id、SessionID=jti、tier 映射）。
func TestUIAMLoginMachine(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "ci-bot", ClientSecret: "s3cr3t"})
	if err != nil {
		t.Fatalf("login machine: %v", err)
	}
	if sess.Principal.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("principal type = %q", sess.Principal.PrincipalType)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify machine token: %v", err)
	}
	if p.PrincipalType != api.PrincipalTypeMachine || p.Identifier != "ci-bot" || p.SessionID != "jti-ci-bot" {
		t.Fatalf("machine principal = %+v", p)
	}
	if p.Tier != "" { // tier claim 缺失 → 空串 fail-closed（评审修复 6，与 local 对偶）
		t.Fatalf("machine tier = %q, want \"\" (fail-closed)", p.Tier)
	}
	// 显式 claim 得到受众：system→platform；workspace+space_code→workspace；
	// workspace 无 space_code 不认识 → 空；tenant→enterprise。
	cases := []struct {
		cid   string
		extra map[string]any
		want  string
	}{
		{"sys-bot", map[string]any{"tier": "system"}, string(api.TierPlatform)},
		{"ws-bot", map[string]any{"tier": "workspace", "space_code": "core"}, string(api.TierWorkspace)},
		{"ws2-bot", map[string]any{"tier": "workspace"}, ""},
		{"tn-bot", map[string]any{"tier": "tenant"}, string(api.TierEnterprise)},
	}
	for _, c := range cases {
		stub.appSecrets[c.cid] = "s-" + c.cid
		stub.m2mExtra[c.cid] = c.extra
		sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: c.cid, ClientSecret: "s-" + c.cid})
		if err != nil {
			t.Fatalf("login %s: %v", c.cid, err)
		}
		p, err := svc.Verify(ctx, sess.Token)
		if err != nil {
			t.Fatalf("verify %s: %v", c.cid, err)
		}
		if p.Tier != c.want {
			t.Fatalf("%s tier = %q, want %q", c.cid, p.Tier, c.want)
		}
	}
	// 错误凭证 → 401（不泄露存在性）。
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "ci-bot", ClientSecret: "wrong"}); eiamStatus(err) != 401 {
		t.Fatalf("wrong secret = %v, want 401", err)
	}
}

// TestUIAMMachineAgentClaim agent 令牌透传（对齐 Kotlin PrincipalType 三值：
// machine|agent——Principal 上留 agent 痕迹供消费方做 agent 专属策略/审计）：
// claim principal_type=agent → Verify 的 Principal.PrincipalType=agent（不再
// 归一 machine），仍走机器分支（不落影子目录/人类路径）。
func TestUIAMMachineAgentClaim(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	stub.appSecrets["ag-bot"] = "s-ag"
	stub.m2mExtra["ag-bot"] = map[string]any{"principal_type": "agent"}
	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "ag-bot", ClientSecret: "s-ag"})
	if err != nil {
		t.Fatalf("login agent machine: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify agent token: %v", err)
	}
	if p.PrincipalType != api.PrincipalTypeAgent {
		t.Fatalf("agent principal type = %q, want agent", p.PrincipalType)
	}
	if p.Identifier != "ag-bot" || p.SessionID != "jti-ag-bot" {
		t.Fatalf("agent principal = %+v", p)
	}
	// LoginMachine 的即时 Principal 恒 machine（换发响应不含 claims 解析，
	// 权威判别以 Verify 为准——README 文档化）；machine claim 仍是 machine。
	stub.appSecrets["m-bot"] = "s-m"
	stub.m2mExtra["m-bot"] = map[string]any{"principal_type": "machine"}
	msess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "m-bot", ClientSecret: "s-m"})
	if err != nil || msess.Principal.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("machine claim login: %+v, %v", msess.Principal, err)
	}
	mp, err := svc.Verify(ctx, msess.Token)
	if err != nil || mp.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("machine claim verify: %+v, %v", mp, err)
	}
}

// TestUIAMRegisterMachine M2M 应用创建（app_type/grant_types 固定形状）→ 影子
// 回填 uiam_application_id；code 冲突透传 409。
func TestUIAMRegisterMachine(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, db := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	creds, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "sync-bot", DisplayName: "同步机器人"})
	if err != nil {
		t.Fatalf("register machine: %v", err)
	}
	if creds.Machine.ClientID != "sync-bot" || creds.ClientSecret != "secret-sync-bot" {
		t.Fatalf("credentials = %+v", creds)
	}
	// 影子行携带 application uuid。
	machines, _ := localiam.NewGormMachineStore(db).List(ctx)
	if len(machines) != 1 || machines[0].Attributes["uiam_application_id"] == "" {
		t.Fatalf("machine shadow = %+v", machines)
	}
	// 冲突透传。
	if _, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "dup-bot"}); eiamStatus(err) != 409 {
		t.Fatalf("conflict = %v, want 409", err)
	}
}

// TestUIAMRotateAndStatusMachine uuid 解析（影子缓存 → filter 反查）→ reset/
// suspend/activate 端点；retired 映射 suspend + 影子终态。
func TestUIAMRotateAndStatusMachine(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, db := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	// ci-bot 不在影子（模拟存量应用）→ filter 反查 app-lookup-uuid。
	secret, err := e.RotateMachineSecret(ctx, "ci-bot")
	if err != nil || secret != "rotated-secret" {
		t.Fatalf("rotate = %q, %v", secret, err)
	}
	if stub.hitsOf("app_reset:app-lookup-uuid") != 1 {
		t.Fatalf("reset hits = %d", stub.hitsOf("app_reset:app-lookup-uuid"))
	}
	// 影子内机器（RegisterMachine 建）走缓存路径。
	creds, _ := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "sync-bot"})
	appUUID := creds.Machine.Attributes["uiam_application_id"].(string)
	if err := e.SetMachineStatus(ctx, "sync-bot", api.MachineStatusSuspended); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if stub.hitsOf("app_suspend:"+appUUID) != 1 {
		t.Fatalf("suspend hits = %d (app=%s)", stub.hitsOf("app_suspend:"+appUUID), appUUID)
	}
	if err := e.SetMachineStatus(ctx, "sync-bot", api.MachineStatusActive); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if stub.hitsOf("app_activate:"+appUUID) != 1 {
		t.Fatalf("activate hits = %d", stub.hitsOf("app_activate:"+appUUID))
	}
	// retired：远端身份服务端无退役端点 → suspend 承担断流，影子标终态。
	if err := e.SetMachineStatus(ctx, "sync-bot", api.MachineStatusRetired); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if stub.hitsOf("app_suspend:"+appUUID) != 2 {
		t.Fatalf("retire-as-suspend hits = %d", stub.hitsOf("app_suspend:"+appUUID))
	}
	machines, _ := localiam.NewGormMachineStore(db).List(ctx)
	for _, m := range machines {
		if m.ClientID == "sync-bot" && m.Status != api.MachineStatusRetired {
			t.Fatalf("retired shadow = %+v", m)
		}
	}
}

// TestUIAMAgents AIC 登记/查询/状态端点：大写常量 ↔ kit 小写映射；MachineID
// 命中影子目录（application uuid 解析）；悬空 machine → 404。
func TestUIAMAgents(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	creds, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "sync-bot"})
	if err != nil {
		t.Fatalf("register machine: %v", err)
	}
	a, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.300.1", AICType: api.AICTypeOntology})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if a.AICStatus != api.AICStatusRegistered || a.Source != "manual" || a.RegisteredAt == nil {
		t.Fatalf("agent = %+v", a)
	}
	if a.MachineID != creds.Machine.ID {
		t.Fatalf("agent MachineID = %s, want kit machine uuid", a.MachineID)
	}
	// 查询映射（application_id 承载在 wire；kit 侧 MachineID 已回写）。
	got, err := e.GetAgentByAIC(ctx, "1.2.156.44.300.1")
	if err != nil || got.ID != a.ID {
		t.Fatalf("get by aic = %+v, %v", got, err)
	}
	// 状态端点（kit 收 AIC → 查 uuid → suspend）。
	susp, err := e.SuspendAgent(ctx, "1.2.156.44.300.1")
	if err != nil || susp.AICStatus != api.AICStatusSuspended {
		t.Fatalf("suspend agent = %+v, %v", susp, err)
	}
	if stub.hitsOf("agent_suspend") != 1 {
		t.Fatalf("agent suspend hits = %d", stub.hitsOf("agent_suspend"))
	}
	if _, err := e.ResumeAgent(ctx, "1.2.156.44.300.1"); err != nil {
		t.Fatalf("resume agent: %v", err)
	}
	if _, err := e.RevokeAgent(ctx, "1.2.156.44.300.1"); err != nil {
		t.Fatalf("revoke agent: %v", err)
	}
	// 格式校验与 local 同一执法。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{MachineID: creds.Machine.ID,
		AIC: "not-oid", AICType: api.AICTypeOntology}); eiamStatus(err) != 400 {
		t.Fatalf("bad aic = %v, want 400", err)
	}
	// 悬空 machine_id → 404 fail-closed。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{MachineID: "no-such",
		AIC: "1.2.3", AICType: api.AICTypeOntology}); eiamStatus(err) != 404 {
		t.Fatalf("dangling machine = %v, want 404", err)
	}
}

// TestUIAMOrgs 组织面：Create/Update/Move/Delete/List（树拍平）；
// SetOrgMembers/ListOrgMembers 501（服务端挂载端点收内部 Long id，文档化裁决）。
func TestUIAMOrgs(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	_ = svc.(api.EIAMService) // EIAMService 断言恒成功（方法面在 *Service 上）
	o := svc.(api.OrgService)

	org, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "example", Name: "研发部", Code: "rd"})
	if err != nil || org.ID == "" || org.Status != api.OrgStatusActive {
		t.Fatalf("create org = %+v, %v", org, err)
	}
	updated, err := o.UpdateOrg(ctx, org.ID, &api.OrgUpdate{Name: strPtrEIAM("研发二部")})
	if err != nil || updated.Name != "研发二部" {
		t.Fatalf("update org = %+v, %v", updated, err)
	}
	// code 变更不支持（远端身份服务端 update 白名单无 code）→ 400。
	if _, err := o.UpdateOrg(ctx, org.ID, &api.OrgUpdate{Code: strPtrEIAM("rd2")}); eiamStatus(err) != 400 {
		t.Fatalf("code change = %v, want 400", err)
	}
	moved, err := o.MoveOrg(ctx, org.ID, "tree-root-1")
	if err != nil {
		t.Fatalf("move org: %v", err)
	}
	if moved.ParentID != "tree-root-1" {
		t.Fatalf("moved org = %+v", moved)
	}
	orgs, err := o.ListOrgs(ctx, "example")
	if err != nil || len(orgs) != 3 { // 总部 + 研发部(树桩) + 新建
		t.Fatalf("orgs = %+v, %v", orgs, err)
	}
	if err := o.DeleteOrg(ctx, org.ID); err != nil {
		t.Fatalf("delete org: %v", err)
	}
	// 成员挂载面 501（服务端挂载端点收内部 Long id，§8 批次五裁决）。
	if err := o.SetOrgMembers(ctx, org.ID, []string{"id1"}); eiamStatus(err) != 501 {
		t.Fatalf("SetOrgMembers = %v, want 501", err)
	}
	if _, err := o.ListOrgMembers(ctx, org.ID); eiamStatus(err) != 501 {
		t.Fatalf("ListOrgMembers = %v, want 501", err)
	}
}

// TestUIAMOrgsTreeError 树端点故障时 ListOrgs/MoveOrg 必须如实报错而非吞成
// 空列表（评审修复 3：空树与读失败对调用方是两种语义）。
func TestUIAMOrgsTreeError(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	stub.badTree = true
	svc, _ := newEIAMService(t, stub)
	o := svc.(api.OrgService)

	if orgs, err := o.ListOrgs(ctx, "example"); err == nil {
		t.Fatalf("ListOrgs on broken tree = %+v, want error", orgs)
	}
	if _, err := o.MoveOrg(ctx, "tree-root-1", "tree-child-1"); err == nil {
		t.Fatalf("MoveOrg on broken tree = nil, want error")
	}
}

// TestUIAMLoginInTier tier 校验不适用（= Login 透传）；未知 tier → 400；
// 会话 tier 由 Verify claims 映射（tier=system → platform）。
func TestUIAMLoginInTier(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)
	e := svc.(api.EIAMService)

	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "13800138000", Password: "old-pass"},
		Tier:         "bogus"}); eiamStatus(err) != 400 {
		t.Fatalf("unknown tier = %v, want 400", err)
	}
	// stub 未实现 /v1/login（既有 stubUIAM 覆盖）——本例只验证透传路径打到
	// 认证面：桩返回 404 视为"已透传到 远端身份服务端端点"。
	_, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "13800138000", Password: "old-pass"},
		Tier:         string(api.TierEnterprise)})
	if eiamStatus(err) == 400 {
		t.Fatalf("LoginInTier should not validate tier against local backend_tier: %v", err)
	}

}

// TestUIAMVerifyTierClaimsMapping 用户会话的 tier claims 映射（§5）：system →
// platform；workspace+space_code → workspace；workspace 无 space / tenant /
// 缺失 → enterprise；TenantCode 一并填充。
func TestUIAMVerifyTierClaimsMapping(t *testing.T) {
	ctx := context.Background()
	stub := newStubEIAM(t)
	svc, _ := newEIAMService(t, stub)

	cases := []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"system→platform", map[string]any{"tier": "system"}, string(api.TierPlatform)},
		{"workspace+space→workspace", map[string]any{"tier": "workspace", "space_code": "sp1"}, string(api.TierWorkspace)},
		{"workspace-no-space→enterprise", map[string]any{"tier": "workspace"}, string(api.TierEnterprise)},
		{"tenant→enterprise", map[string]any{"tier": "tenant"}, string(api.TierEnterprise)},
		{"missing→enterprise", map[string]any{}, string(api.TierEnterprise)},
	}
	for _, tc := range cases {
		claims := map[string]any{
			"sub": "13800138000", "phone": "13800138000", "user_id": "u1",
			"tenant_code": "example",
			"iat":         time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		}
		for k, v := range tc.extra {
			claims[k] = v
		}
		p, err := svc.Verify(ctx, stub.key.signToken(t, claims))
		if err != nil {
			t.Fatalf("%s: verify: %v", tc.name, err)
		}
		if p.Tier != tc.want {
			t.Fatalf("%s: tier = %q, want %q", tc.name, p.Tier, tc.want)
		}
		if p.TenantCode != "example" || p.PrincipalType != "" || p.DataScope != "" {
			t.Fatalf("%s: principal = %+v", tc.name, p)
		}
	}
}

// strPtrEIAM 是本文件的字符串指针便捷（uiam_test 包独立于 local_test）。
func strPtrEIAM(v string) *string { return &v }
