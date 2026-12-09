package uiam

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Client 是远端身份服务端的自写 HTTP 客户端：/v1 认证面（登录/登出/权限）+
// /admv1 管理面（建号/重置密码/成员/应用/agent 登记/组织，走 S2S
// client_credentials 机器令牌）。错误统一归一为 api.Error（400/401/403/404/
// 409 保留语义码，5xx/网络故障 → 503）。
//
// 传输约定：X-Tenant-Code 头承载租户（单租户绑定，认证面与管理面每请求必带，
// 与 TS/Kotlin SDK 的多租户口径一致——服务端 TenantResolverFilter 读头）；
// 管理面 Bearer 机器令牌由 S2S 缓存供给，认证面按调用透传用户令牌。
type Client struct {
	cfg Config
	hc  *http.Client
	s2s *S2S
}

func NewClient(cfg Config) *Client {
	norm, _ := cfg.Normalize()
	hc := &http.Client{Timeout: norm.Timeout}
	return &Client{cfg: norm, hc: hc, s2s: NewS2S(norm, hc)}
}

// ---- wire 形状 ----

// UserInfo 是登录响应中的用户摘要。
type UserInfo struct {
	UserID     string `json:"user_id"`
	Username   string `json:"username"`
	Nickname   string `json:"nickname"`
	Email      string `json:"email"`
	Phone      string `json:"phone"`
	Avatar     string `json:"avatar"`
	TenantCode string `json:"tenant_code"`
}

// LoginResult 对齐服务端登录类端点的 wire 契约：requires_mfa/mfa_token 与
// requires_tenant_selection/selection_token/available_tenants 键齐备，供
// 结构化 PendingError 承载中间凭证。
type LoginResult struct {
	AccessToken             string          `json:"access_token"`
	ExpiresIn               int             `json:"expires_in"`
	User                    UserInfo        `json:"user"`
	RequiresTenantSelection bool            `json:"requires_tenant_selection"`
	SelectionToken          string          `json:"selection_token"`
	AvailableTenants        []api.TenantRef `json:"available_tenants"`
	RequiresMFA             bool            `json:"requires_mfa"`
	MFAToken                string          `json:"mfa_token"`
}

// wirePagination 是列表端点分页信封的分页元数据（wire snake_case，
// {total,size,page,pages}）。
type wirePagination struct {
	Total int64 `json:"total"`
	Size  int64 `json:"size"`
	Page  int64 `json:"page"`
	Pages int64 `json:"pages"`
}

// wirePage 是列表端点的分页信封（PageResult：{data, pagination}）。
type wirePage[T any] struct {
	Data       []T             `json:"data"`
	Pagination *wirePagination `json:"pagination"`
}

// ---- 传输 ----

// do 发送请求并处理响应：统一头（Accept/JSON/可选 Bearer/X-Tenant-Code）、
// 1MiB 响应上限、非 2xx 归一 mapError。
func (c *Client) do(ctx context.Context, method, rawURL string, body any, bearer string, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return api.NewError(500, "uiam: 请求编码失败: "+err.Error())
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return api.NewError(503, "uiam: 构造请求失败: "+err.Error())
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if c.cfg.TenantCode != "" {
		req.Header.Set("X-Tenant-Code", c.cfg.TenantCode)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return api.NewError(503, "uiam: 请求失败: "+err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapError(resp.StatusCode, raw)
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return api.NewError(502, "uiam: 响应解析失败: "+err.Error())
	}
	return nil
}

func (c *Client) json(ctx context.Context, method, path string, body any, bearer string, out any) error {
	return c.do(ctx, method, c.cfg.BaseURL+path, body, bearer, out)
}

// adminJSON 是 S2S 管理面 JSON 调用：Bearer 机器令牌 + X-Tenant-Code（单租户
// 绑定），错误归一 mapError（401/403/404/409/503 语义保留）。
func (c *Client) adminJSON(ctx context.Context, method, path string, body, out any) error {
	token, err := c.s2s.Token(ctx)
	if err != nil {
		return err
	}
	return c.json(ctx, method, path, body, token, out)
}

// mapError 把非 2xx 响应归一为 api.Error。错误体兼容两种形态：RFC 9457
// problem+json（code 为非空字符串判别式，取 detail → title → code）与旧
// {code,message} 信封；都不匹配时退化为响应体原文。语义码 400/401/403/404/
// 409 保留，5xx → 503。
func mapError(status int, body []byte) error {
	msg := ""
	var problem struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err == nil && problem.Code != "" {
		msg = problem.Detail
		if msg == "" {
			msg = problem.Title
		}
		if msg == "" {
			msg = problem.Code
		}
	} else {
		var legacy struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &legacy)
		msg = legacy.Message
	}
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	switch status {
	case http.StatusBadRequest:
		return api.NewError(400, "uiam: "+msg)
	case http.StatusUnauthorized:
		return api.NewError(401, "uiam: "+msg)
	case http.StatusForbidden:
		return api.NewError(403, "uiam: "+msg)
	case http.StatusNotFound:
		return api.NewError(404, "uiam: "+msg)
	case http.StatusConflict:
		return api.NewError(409, "uiam: "+msg)
	}
	if status >= 500 {
		return api.NewError(503, fmt.Sprintf("uiam: http %d: %s", status, msg))
	}
	return api.NewError(status, "uiam: "+msg)
}

// ---- 认证面 ----

// Login 走 POST /v1/login（identifier/password；租户由 X-Tenant-Code 头承载）。
func (c *Client) Login(ctx context.Context, identifier, password string) (*LoginResult, error) {
	body := map[string]string{"identifier": identifier, "password": password}
	var out LoginResult
	if err := c.json(ctx, http.MethodPost, "/v1/login", body, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyMFA 走 POST /v1/auth/mfa/verify（wire 键 mfa_token/code）；返回与登录
// 同形的 LoginResult（真实令牌）。服务端一次性消费 mfa_token（验证对错都删，
// 防重放）。
func (c *Client) VerifyMFA(ctx context.Context, mfaToken, code string) (*LoginResult, error) {
	body := map[string]string{"mfa_token": mfaToken, "code": code}
	var out LoginResult
	if err := c.json(ctx, http.MethodPost, "/v1/auth/mfa/verify", body, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SelectTenant 走 POST /v1/login/select-tenant（selection_token 免密与
// identifier+password 重登双路径）。selectionToken 免密路径服务端强制携带
// identifier；缺字段交由服务端校验裁决，kit 不复读。
func (c *Client) SelectTenant(ctx context.Context, req *api.SelectTenantRequest) (*LoginResult, error) {
	body := map[string]string{
		"identifier":      req.Identifier,
		"tenant_code":     req.TenantCode,
		"space_code":      req.SpaceCode,
		"selection_token": req.SelectionToken,
	}
	if req.Password != "" {
		body["password"] = req.Password
	}
	var out LoginResult
	if err := c.json(ctx, http.MethodPost, "/v1/login/select-tenant", body, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Logout 走 POST /v1/logout（jti 黑名单吊销）；需携带"待吊销令牌"本身（可能是
// 别的会话的令牌）。
func (c *Client) Logout(ctx context.Context, bearer string) error {
	return c.json(ctx, http.MethodPost, "/v1/logout", nil, bearer, nil)
}

// AvailableTenants 跨租户候选（GET /v1/auth/available-tenants?identifier=）。
func (c *Client) AvailableTenants(ctx context.Context, identifier string) ([]api.TenantRef, error) {
	q := url.Values{"identifier": {identifier}}
	var out struct {
		Tenants []api.TenantRef `json:"tenants"`
	}
	if err := c.json(ctx, http.MethodGet, "/v1/auth/available-tenants?"+q.Encode(), nil, "", &out); err != nil {
		return nil, err
	}
	return out.Tenants, nil
}

// SwitchTenantSession 会话内换目标租户令牌（POST /v1/token/switch-tenant；
// 请求体 {target_tenant_code}，旧 token 由服务端作废——与 kit opaque「作废
// 旧 token 再签发」语义同构）。
func (c *Client) SwitchTenantSession(ctx context.Context, bearer, targetTenantCode string) (*LoginResult, error) {
	body := map[string]string{"target_tenant_code": targetTenantCode}
	var out LoginResult
	if err := c.json(ctx, http.MethodPost, "/v1/token/switch-tenant", body, bearer, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Permissions 走 GET /v1/user/permissions：当前登录用户的扁平权限列表
// （裸数组，非分页信封；条目为含 code 键的对象，兼容纯字符串条目）。
func (c *Client) Permissions(ctx context.Context, bearer string) ([]string, error) {
	var items []json.RawMessage
	if err := c.json(ctx, http.MethodGet, "/v1/user/permissions", nil, bearer, &items); err != nil {
		return nil, err
	}
	return parsePermissionItems(items), nil
}

// parsePermissionItems 解析权限条目：兼容对象 {code} 与纯字符串两种形态；
// 无法识别的条目跳过。
func parsePermissionItems(items []json.RawMessage) []string {
	out := make([]string, 0, len(items))
	for _, raw := range items {
		var obj struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(raw, &obj); err == nil && obj.Code != "" {
			out = append(out, obj.Code)
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// ClientCredentialsToken 任意 client 的机器令牌换发（POST /oidc/token，
// client_credentials 标准端点；LoginMachine 用——与 S2S（配置凭据缓存）不同，
// 此处按请求凭据即时换发不缓存）。
func (c *Client) ClientCredentialsToken(ctx context.Context, clientID, clientSecret string) (string, int, error) {
	form := strings.NewReader("grant_type=client_credentials&client_id=" + url.QueryEscape(clientID) +
		"&client_secret=" + url.QueryEscape(clientSecret))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/oidc/token", form)
	if err != nil {
		return "", 0, api.NewError(503, "uiam: 构造 token 请求失败: "+err.Error())
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Tenant-Code", c.cfg.TenantCode)
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", 0, api.NewError(503, "uiam: 机器令牌获取失败: "+err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, mapError(resp.StatusCode, raw)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		return "", 0, api.NewError(502, "uiam: token 响应缺少 access_token")
	}
	return out.AccessToken, out.ExpiresIn, nil
}

// ---- 管理面（S2S）----

// BatchImportUser 建号（单条，POST /admv1/users/batch；member_type 恒
// EXTERNAL）。服务端按条幂等（CREATED/EXISTED/FAILED）。
func (c *Client) BatchImportUser(ctx context.Context, u ImportUser) (membershipID string, err error) {
	if u.MemberType == "" {
		u.MemberType = "EXTERNAL"
	}
	var out struct {
		Items []struct {
			Status       string `json:"status"`
			Message      string `json:"message"`
			MembershipID string `json:"membership_id"`
		} `json:"items"`
	}
	if err := c.adminJSON(ctx, http.MethodPost, "/admv1/users/batch", map[string]any{"users": []ImportUser{u}}, &out); err != nil {
		return "", err
	}
	if len(out.Items) == 1 {
		item := out.Items[0]
		if item.Status == "FAILED" {
			return "", api.NewError(409, "uiam: 建号失败: "+item.Message)
		}
		return item.MembershipID, nil
	}
	return "", nil
}

// FindUserIDByFilter 按宿主主键（external_id）反查 membership uuid（运行期
// 对照通道）：GET /admv1/users?filter=external_id==<value>。data 键缺失（非
// 信封形态）→ 502 契约违约；空 data → api.ErrNotFound（"查无此人可区分"的
// 404 语义）。
func (c *Client) FindUserIDByFilter(ctx context.Context, externalID string) (string, error) {
	q := url.Values{"filter": {"external_id==" + externalID}, "size": {"1"}}
	page, err := c.adminListRaw(ctx, "/admv1/users?"+q.Encode())
	if err != nil {
		return "", err
	}
	if len(page) == 0 {
		return "", api.ErrNotFound
	}
	var first struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(page[0], &first); err != nil || first.ID == "" {
		return "", api.ErrNotFound
	}
	return first.ID, nil
}

// adminListRaw 请求列表端点并返回分页信封的 data 条目；data 键缺失（或非
// 信封形态）→ 502 契约违约，由调用方按各自语义处置（fail-closed / 404）。
func (c *Client) adminListRaw(ctx context.Context, query string) ([]json.RawMessage, error) {
	token, err := c.s2s.Token(ctx)
	if err != nil {
		return nil, err
	}
	var page wirePage[json.RawMessage]
	if err := c.json(ctx, http.MethodGet, query, nil, token, &page); err != nil {
		return nil, err
	}
	if page.Data == nil {
		return nil, api.NewError(502, "uiam: 列表响应缺少 data 信封（应为 PageResult {data,pagination}）")
	}
	return page.Data, nil
}

// userDetailWire 是成员列表条目的 wire 形状（kit 投影只取映射所需子集）。
type userDetailWire struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Phone       string `json:"phone"`
	MemberType  string `json:"member_type"`
	Status      *int   `json:"status"`
	ExternalID  string `json:"external_id"`
	CreatedAt   string `json:"created_at"`
}

// ListUsers 分页拉取租户成员（GET /admv1/users，分页信封）。
func (c *Client) ListUsers(ctx context.Context, page, size int) (*wirePage[userDetailWire], error) {
	q := url.Values{"page": {strconv.Itoa(page)}, "size": {strconv.Itoa(size)}}
	var out wirePage[userDetailWire]
	if err := c.adminJSON(ctx, http.MethodGet, "/admv1/users?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, api.NewError(502, "uiam: 列表响应缺少 data 信封（应为 PageResult {data,pagination}）")
	}
	return &out, nil
}

// ResetPassword 管理面重置密码（POST /admv1/users/{id}/reset-password）。
func (c *Client) ResetPassword(ctx context.Context, userID, newPassword string) error {
	return c.adminJSON(ctx, http.MethodPost, "/admv1/users/"+url.PathEscape(userID)+"/reset-password",
		map[string]string{"new_password": newPassword}, nil)
}

// SuspendUser 停用成员（POST /admv1/users/{id}/suspend；{id}=membership
// uuid）。服务端即时断流存量 token（授权记录删除 + jti 拉黑）。
func (c *Client) SuspendUser(ctx context.Context, membershipUUID string) error {
	return c.adminJSON(ctx, http.MethodPost, "/admv1/users/"+membershipUUID+"/suspend", struct{}{}, nil)
}

// ActivateUser 启用成员（POST /admv1/users/{id}/activate）。
func (c *Client) ActivateUser(ctx context.Context, membershipUUID string) error {
	return c.adminJSON(ctx, http.MethodPost, "/admv1/users/"+membershipUUID+"/activate", struct{}{}, nil)
}

// ---- 机器身份（/admv1/applications）----

// applicationSecretResp 是创建应用/重置密钥响应（client_secret 仅创建/轮换时
// 返回一次）。
type applicationSecretResp struct {
	ID              string `json:"id"`
	ClientID        string `json:"client_id"`
	Name            string `json:"name"`
	ClientSecret    string `json:"client_secret"`
	SecretExposedAt string `json:"secret_exposed_at"`
}

// applicationBrief 是应用列表条目的 kit 投影（wire 子集，未用字段不解码）。
type applicationBrief struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
}

// CreateApplication 建 M2M 应用（POST /admv1/applications）。code 规则
// ^[a-z0-9-]+$；app_type=SERVICE + grant_types=[client_credentials] 是 kit
// 机器身份的固定形状。
func (c *Client) CreateApplication(ctx context.Context, code, name string) (*applicationSecretResp, error) {
	var out applicationSecretResp
	body := map[string]any{
		"code": code, "name": name, "app_type": "SERVICE",
		"grant_types": []string{"client_credentials"},
	}
	if err := c.adminJSON(ctx, http.MethodPost, "/admv1/applications", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetApplicationSecret 轮换应用密钥（POST /admv1/applications/{id}/
// reset-secret；{id} 是 application uuid 非 client_id）。旧 secret 立即失效。
func (c *Client) ResetApplicationSecret(ctx context.Context, appUUID string) (string, error) {
	var out applicationSecretResp
	if err := c.adminJSON(ctx, http.MethodPost,
		"/admv1/applications/"+url.PathEscape(appUUID)+"/reset-secret", nil, &out); err != nil {
		return "", err
	}
	return out.ClientSecret, nil
}

// ApplicationUUIDByClientID 经 filter=client_id==<clientID> 反查 application
// uuid（GET /admv1/applications；空结果 → 404。filter selector 白名单以服务端
// 为准——client_id 不在白名单时该通道退化，由调用方透传错误）。
func (c *Client) ApplicationUUIDByClientID(ctx context.Context, clientID string) (string, error) {
	q := url.Values{"filter": {"client_id==" + clientID}, "size": {"1"}}
	token, err := c.s2s.Token(ctx)
	if err != nil {
		return "", err
	}
	var page wirePage[applicationBrief]
	if err := c.json(ctx, http.MethodGet, "/admv1/applications?"+q.Encode(), nil, token, &page); err != nil {
		return "", err
	}
	if page.Data == nil {
		return "", api.NewError(502, "uiam: 列表响应缺少 data 信封（应为 PageResult {data,pagination}）")
	}
	if len(page.Data) == 0 || page.Data[0].ID == "" {
		return "", api.ErrNotFound
	}
	return page.Data[0].ID, nil
}

// SuspendApplication/ActivateApplication 停用/启用应用（POST
// /admv1/applications/{id}/suspend|activate；停用即吊销全部令牌——存量
// token 立即 401，是服务端的机器会话断流执法点）。
func (c *Client) SuspendApplication(ctx context.Context, appUUID string) error {
	return c.adminJSON(ctx, http.MethodPost, "/admv1/applications/"+appUUID+"/suspend", struct{}{}, nil)
}

func (c *Client) ActivateApplication(ctx context.Context, appUUID string) error {
	return c.adminJSON(ctx, http.MethodPost, "/admv1/applications/"+appUUID+"/activate", struct{}{}, nil)
}

// ---- Agent AIC 登记（/admv1/agent-identities；状态值为大写常量
// （PENDING/REGISTERED/…），kit 侧统一映射小写）----

// agentIdentityWire 是 agent 登记行的 wire 形状。
type agentIdentityWire struct {
	ID            string `json:"id"`
	AIC           string `json:"aic"`
	AICType       string `json:"aic_type"`
	AICStatus     string `json:"aic_status"`
	OntologyAIC   string `json:"ontology_aic"`
	AICIssuer     string `json:"aic_issuer"`
	ApplicationID string `json:"application_id"`
	Source        string `json:"source"`
	RegisteredAt  string `json:"registered_at"`
	RevokedAt     string `json:"revoked_at"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// agentWireToAPI 做 wire → kit 映射：大小写常量归一小写（服务端 UPPER ↔ kit
// lower，UserDetailResp member_type 同款口径）；machineID 承载 application
// uuid（远端身份服务端模式的 OAuth2 载体寻址键）。
func agentWireToAPI(w *agentIdentityWire) *api.AgentIdentity {
	a := &api.AgentIdentity{ID: w.ID, AIC: w.AIC,
		AICType:     strings.ToLower(w.AICType),
		AICStatus:   strings.ToLower(w.AICStatus),
		OntologyAIC: w.OntologyAIC, AICIssuer: w.AICIssuer,
		MachineID: w.ApplicationID, Source: strings.ToLower(w.Source)}
	a.CreatedAt = parseWireTime(w.CreatedAt)
	a.UpdatedAt = parseWireTime(w.UpdatedAt)
	if t := parseWireTime(w.RegisteredAt); !t.IsZero() {
		a.RegisteredAt = &t
	}
	if t := parseWireTime(w.RevokedAt); !t.IsZero() {
		a.RevokedAt = &t
	}
	return a
}

// parseWireTime 解析 OffsetDateTime 文本；空串/坏值 → 零值（资料面字段，
// 不因时间格式断流）。
func parseWireTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

// RegisterAgentIdentity 登记 AIC（POST /admv1/agent-identities；请求体
// aic/applicationId/aicIssuer/ontologyAic）。
func (c *Client) RegisterAgentIdentity(ctx context.Context, aic, applicationUUID, aicIssuer, ontologyAIC string) (*api.AgentIdentity, error) {
	body := map[string]any{"aic": aic, "applicationId": applicationUUID}
	if aicIssuer != "" {
		body["aicIssuer"] = aicIssuer
	}
	if ontologyAIC != "" {
		body["ontologyAic"] = ontologyAIC
	}
	var out agentIdentityWire
	if err := c.adminJSON(ctx, http.MethodPost, "/admv1/agent-identities", body, &out); err != nil {
		return nil, err
	}
	return agentWireToAPI(&out), nil
}

// GetAgentByAIC 按 AIC 精确查（GET /admv1/agent-identities/aic/{aic}）。
func (c *Client) GetAgentByAIC(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	var out agentIdentityWire
	if err := c.adminJSON(ctx, http.MethodGet, "/admv1/agent-identities/aic/"+aic, nil, &out); err != nil {
		return nil, err
	}
	return agentWireToAPI(&out), nil
}

// AgentIdentityAction 状态迁移端点（POST .../{id}/suspend|resume|revoke；
// {id} 是登记 uuid——kit 契约收 AIC，实现先精确查再迁）。
func (c *Client) AgentIdentityAction(ctx context.Context, agentUUID, action string) (*api.AgentIdentity, error) {
	var out agentIdentityWire
	if err := c.adminJSON(ctx, http.MethodPost,
		"/admv1/agent-identities/"+agentUUID+"/"+action, struct{}{}, &out); err != nil {
		return nil, err
	}
	return agentWireToAPI(&out), nil
}

// ---- 组织（/admv1/organizations）----

// CreateOrganizationRequest 是建组织的请求体（wire 键与 R2 组织枚举对齐：
// type 小写枚举；kit 固定传 DEPARTMENT，见 service.CreateOrg 评审记录）。
type CreateOrganizationRequest struct {
	TenantID  string `json:"tenant_id"`
	ParentID  string `json:"parent_id,omitempty"` // 父组织 uuid（根节点不传）
	Type      string `json:"type"`
	Code      string `json:"code,omitempty"` // 幂等反查键（可选）
	Name      string `json:"name"`
	SortOrder *int   `json:"sort_order,omitempty"`
}

// UpdateOrganizationRequest 是改组织的请求体（服务端 update 白名单无 code）。
type UpdateOrganizationRequest struct {
	Name      string `json:"name,omitempty"`
	SortOrder *int   `json:"sort_order,omitempty"`
	Status    *int   `json:"status,omitempty"` // 1 = 启用, 0 = 禁用
}

// organizationWire 是组织端点响应的 kit 投影（wire 子集，未用字段不解码）。
type organizationWire struct {
	ID        string `json:"id"`
	ParentID  string `json:"parent_id"`
	Code      string `json:"code"`
	Name      string `json:"name"`
	SortOrder *int   `json:"sort_order"`
	Status    *int   `json:"status"` // 1 = 启用, 0 = 禁用
}

// CreateOrganization 建组织（POST /admv1/organizations）。
func (c *Client) CreateOrganization(ctx context.Context, req *CreateOrganizationRequest) (*organizationWire, error) {
	var out organizationWire
	if err := c.adminJSON(ctx, http.MethodPost, "/admv1/organizations", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateOrganization 改组织（PUT /admv1/organizations/{id}；路径 id 为组织
// uuid）。
func (c *Client) UpdateOrganization(ctx context.Context, id string, req *UpdateOrganizationRequest) (*organizationWire, error) {
	var out organizationWire
	if err := c.adminJSON(ctx, http.MethodPut,
		"/admv1/organizations/"+url.PathEscape(id), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// orgTreeNode 是 GET /admv1/organizations/tree 的节点（裸数组非分页信封）。
type orgTreeNode struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Code      string        `json:"code"`
	ParentID  string        `json:"parent_id"`
	SortOrder *int          `json:"sort_order"`
	Status    *int          `json:"status"`
	Children  []orgTreeNode `json:"children"`
}

// OrgTree 拉取完整组织树（GET /admv1/organizations/tree；租户按 X-Tenant-Code
// 头解析——kit 单租户绑定）。
func (c *Client) OrgTree(ctx context.Context) ([]orgTreeNode, error) {
	var out []orgTreeNode
	if err := c.adminJSON(ctx, http.MethodGet, "/admv1/organizations/tree", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// MoveOrganization 移动组织（POST /admv1/organizations/{childId}/move；
// target_parent_id 空 = 移到根）。
func (c *Client) MoveOrganization(ctx context.Context, childUUID, targetParentUUID string) error {
	body := map[string]any{}
	if targetParentUUID != "" {
		body["targetParentId"] = targetParentUUID
	}
	return c.adminJSON(ctx, http.MethodPost, "/admv1/organizations/"+childUUID+"/move", body, nil)
}

// DeleteOrganization 删除组织（DELETE /admv1/organizations/{id}）。
func (c *Client) DeleteOrganization(ctx context.Context, orgUUID string) error {
	return c.adminJSON(ctx, http.MethodDelete, "/admv1/organizations/"+orgUUID, nil, nil)
}

// randomHex8 生成 client_id 缺省段（agent- 前缀 + 8 字节 hex）。
func randomHex8() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("uiam: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
