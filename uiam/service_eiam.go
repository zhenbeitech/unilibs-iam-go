package uiam

// EIAM 扩展面（DESIGN-EIAM §2.8/§5）的 uiam 实现：uiam.Service 同批实现
// api.EIAMService + api.OrgService——方法恒定义（svc.(api.EIAMService) 断言
// 恒成功），装配与否由运行时行为表达（影子存储缺席 → 501）。
//
// 两类硬边界（§5 契约级声明）：
//   - 租户治理四方法恒 501：/sysv1 系统凭据面在单 S2S client 架构下不可达，
//     租户生命周期治理权威在 远端身份服务端平台运营面；
//   - 寻址限定：带 tenantCode 参数的方法必须等于 cfg.TenantCode（单租户
//     绑定），跨租户管理不支持（跨租户 = 每租户一套 kit 部署）。

import (
	"context"
	"errors"
	"strings"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

var _ api.EIAMService = (*Service)(nil)
var _ api.OrgService = (*Service)(nil)

// requireBoundTenant 是 §5 寻址限定：目标租户必须等于配置租户（cfg.TenantCode
// 为空的逃生门部署下无法寻址，同样拒绝）。
func (s *Service) requireBoundTenant(tenantCode string) error {
	if s.cfg.TenantCode == "" || tenantCode != s.cfg.TenantCode {
		return api.NewError(400, "uiam: uiam 模式单租户绑定，目标租户必须等于配置租户 "+s.cfg.TenantCode)
	}
	return nil
}

// ---- 租户治理（恒 501：/sysv1 系统凭据面不可达，§5）----

func (s *Service) CreateTenant(context.Context, *api.TenantRequest) (*api.Tenant, error) {
	return nil, api.ErrNotImplemented
}

func (s *Service) GetTenant(context.Context, string) (*api.Tenant, error) {
	return nil, api.ErrNotImplemented
}

func (s *Service) ListTenants(context.Context) ([]*api.Tenant, error) {
	return nil, api.ErrNotImplemented
}

func (s *Service) SetTenantStatus(context.Context, string, string) error {
	return api.ErrNotImplemented
}

// ---- 成员 ----

// EnsureMember 幂等建档+挂租户：影子身份 get-or-create（identifier 主标识；
// external_id=本地 uuid 幂等键，Register 同款）→ 推 远端身份服务端 batch-import（管理面
// 强一致：推送失败即失败，与 Register 的登录面 best-effort 不同款）→ 回填
// uiam_user_id → membership 影子。Identifiers 同批挂影子标识目录（§2.5 联动
// 语义由 local 影子实现内置）。
func (s *Service) EnsureMember(ctx context.Context, req *api.EnsureMemberRequest) (*api.Member, error) {
	if s.shadowMembers == nil {
		return nil, api.ErrNotImplemented
	}
	if req == nil || req.Identifier == "" || req.TenantCode == "" {
		return nil, api.ErrBadRequest
	}
	if err := s.requireBoundTenant(req.TenantCode); err != nil {
		return nil, err
	}
	if len(req.Identifiers) > 0 && s.shadowIdentifiers == nil {
		return nil, api.ErrNotImplemented
	}
	rec, err := s.dir.GetByIdentifier(ctx, req.Identifier)
	if err != nil {
		if !isNotFound(err) {
			return nil, err
		}
		rec = &api.Record{Identity: api.Identity{
			ID: api.NewUUID(), Identifier: req.Identifier, DisplayName: req.DisplayName,
			Email: req.Email, Phone: req.Phone, Avatar: req.Avatar,
			Status: api.StatusNormal, Attributes: map[string]any{},
		}}
		if err := s.dir.Create(ctx, rec); err != nil {
			return nil, err
		}
	}
	// 推 远端身份服务端（external_id 幂等：重复推送安全）；membership uuid 回填影子。
	membershipID, err := s.client.BatchImportUser(ctx, ImportUser{
		Username: req.Identifier, ExternalID: rec.ID,
		DisplayName: req.DisplayName, Email: req.Email, Phone: req.Phone,
	})
	if err != nil {
		return nil, err
	}
	if membershipID != "" {
		merged := map[string]any{}
		for k, v := range rec.Attributes {
			merged[k] = v
		}
		merged["uiam_user_id"] = membershipID
		rec.Attributes = merged
		if err := s.dir.Update(ctx, rec.ID, map[string]any{"attributes": merged}); err != nil {
			return nil, err
		}
	}
	for _, ident := range req.Identifiers {
		if lerr := s.shadowIdentifiers.Link(ctx, rec.ID, ident); lerr != nil {
			return nil, lerr
		}
	}
	memberType := req.MemberType
	if memberType == "" {
		memberType = api.MemberTypeStandard
	}
	if err := s.shadowMembers.Upsert(ctx, &api.Member{IdentityID: rec.ID,
		TenantCode: req.TenantCode, MemberType: memberType, Status: api.MemberStatusActive}); err != nil {
		return nil, err
	}
	return s.shadowMembers.Get(ctx, rec.ID, req.TenantCode)
}

func isNotFound(err error) bool { return errors.Is(err, api.ErrNotFound) }

// SetMemberStatus 停用/启用（POST /admv1/users/{id}/suspend|activate；{id}=
// membership uuid，取影子行 uiam_user_id 缓存，缺失按 external_id 反查）。
// 远端身份服务端侧即时断流存量 token；影子成员行同步状态（本地查询面一致）。
func (s *Service) SetMemberStatus(ctx context.Context, identityID, tenantCode, status string) error {
	if s.shadowMembers == nil {
		return api.ErrNotImplemented
	}
	if err := s.requireBoundTenant(tenantCode); err != nil {
		return err
	}
	if status != api.MemberStatusActive && status != api.MemberStatusDisabled {
		return api.ErrBadRequest
	}
	rec, err := s.dir.Get(ctx, identityID)
	if err != nil {
		return err
	}
	userID, err := s.resolveUIAMUserID(ctx, rec)
	if err != nil {
		return err
	}
	if status == api.MemberStatusDisabled {
		err = s.client.SuspendUser(ctx, userID)
	} else {
		err = s.client.ActivateUser(ctx, userID)
	}
	if err != nil {
		return err
	}
	return s.shadowMembers.SetStatus(ctx, identityID, tenantCode, status)
}

// ListMembers 分页查询远端身份服务端权威成员（GET /admv1/users；wire 条目 →
// Member：status Int 1/0 ↔ active/disabled，member_type 大写 ↔ kit 小写；
// IdentityID=external_id（即 kit identity uuid；远端身份服务端原生账号 external_id 为
// 空 → 空串，宿主侧自辨）。membership uuid 不在 kit Member 契约上——
// SetMemberStatus 按身份经影子缓存/external_id 反查解析（resolveUIAMUserID）。
func (s *Service) ListMembers(ctx context.Context, tenantCode string, page, size int) (*api.MemberPage, error) {
	if err := s.requireBoundTenant(tenantCode); err != nil {
		return nil, err
	}
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	res, err := s.client.ListUsers(ctx, page, size)
	if err != nil {
		return nil, err
	}
	members := make([]*api.Member, 0, len(res.Data))
	for _, u := range res.Data {
		m := &api.Member{IdentityID: u.ExternalID, TenantCode: tenantCode,
			MemberType: strings.ToLower(u.MemberType), Status: api.MemberStatusActive,
			CreatedAt: parseWireTime(u.CreatedAt)}
		if u.Status != nil && *u.Status != 1 {
			m.Status = api.MemberStatusDisabled
		}
		members = append(members, m)
	}
	pm := &api.PageMetadata{Size: int64(size), Current: int64(page)}
	if res.Pagination != nil {
		pm.Total = res.Pagination.Total
		pm.Pages = res.Pagination.Pages
		if res.Pagination.Size > 0 {
			pm.Size = res.Pagination.Size
		}
	}
	return &api.MemberPage{Members: members, Page: pm}, nil
}

// ListTenantOptions 跨租户候选（GET /v1/auth/available-tenants?identifier=）；
// 不存在与跨租户探测同响应（空列表，不泄露存在性）。
func (s *Service) ListTenantOptions(ctx context.Context, identifier string) ([]api.TenantRef, error) {
	refs, err := s.client.AvailableTenants(ctx, identifier)
	if err != nil {
		if api.StatusCode(err) == 404 {
			return []api.TenantRef{}, nil
		}
		return nil, err
	}
	if refs == nil {
		refs = []api.TenantRef{}
	}
	return refs, nil
}

// SwitchTenant 会话内换目标租户令牌（POST /v1/token/switch-tenant；旧 token
// 由服务端作废）。目标租户必须等于配置租户（单租户绑定，§5）。
func (s *Service) SwitchTenant(ctx context.Context, token, tenantCode string) (*api.Session, error) {
	if token == "" || tenantCode == "" {
		return nil, api.ErrBadRequest
	}
	if err := s.requireBoundTenant(tenantCode); err != nil {
		return nil, err
	}
	res, err := s.client.SwitchTenantSession(ctx, token, tenantCode)
	if err != nil {
		return nil, err
	}
	identifier := res.User.Phone
	if identifier == "" {
		identifier = res.User.Username
	}
	if identifier == "" {
		return nil, api.NewError(502, "uiam: switch-tenant 响应缺少身份标识")
	}
	return s.sessionFromLoginResp(ctx, res, identifier)
}

// ---- 多标识（本地影子目录，凭证权威在 远端身份服务端——只做目录投影）----

func (s *Service) LinkIdentifier(ctx context.Context, identityID string, ident api.Identifier) error {
	if s.shadowIdentifiers == nil {
		return api.ErrNotImplemented
	}
	if identityID == "" || ident.Type == "" || ident.Value == "" {
		return api.ErrBadRequest
	}
	if _, err := s.dir.Get(ctx, identityID); err != nil {
		return err
	}
	return s.shadowIdentifiers.Link(ctx, identityID, ident)
}

func (s *Service) UnlinkIdentifier(ctx context.Context, identityID, idType, value string) error {
	if s.shadowIdentifiers == nil {
		return api.ErrNotImplemented
	}
	if _, err := s.dir.Get(ctx, identityID); err != nil {
		return err
	}
	return s.shadowIdentifiers.Unlink(ctx, identityID, idType, value)
}

func (s *Service) ListIdentifiers(ctx context.Context, identityID string) ([]api.Identifier, error) {
	if s.shadowIdentifiers == nil {
		return nil, api.ErrNotImplemented
	}
	if _, err := s.dir.Get(ctx, identityID); err != nil {
		return nil, err
	}
	return s.shadowIdentifiers.ListByIdentity(ctx, identityID)
}

// ---- 数据范围（角色治理权威在 远端身份服务端，恒 501，§5）----

func (s *Service) SetRoleScope(context.Context, string, *api.RoleScope) error {
	return api.ErrNotImplemented
}

func (s *Service) GetRoleScope(context.Context, string) (*api.RoleScope, error) {
	return nil, api.ErrNotImplemented
}

// ---- tier 化登录 ----

// LoginInTier 在 uiam 端 = Login + TenantCode hint（§5：端点即权威，身份行无
// 本地 backend_tier，tier 校验不适用；会话 tier 由 Verify 阶段从 claims 映射）。
// 未知 tier 值 → 400（契约入参校验保留）。
func (s *Service) LoginInTier(ctx context.Context, req *api.TieredLoginRequest) (*api.Session, error) {
	if req == nil {
		return nil, api.ErrBadRequest
	}
	switch api.Tier(req.Tier) {
	case "", api.TierUser, api.TierPlatform, api.TierEnterprise, api.TierWorkspace:
	default:
		return nil, api.NewError(400, "uiam: 未知 tier "+req.Tier)
	}
	return s.Login(ctx, &req.LoginRequest)
}

// ---- 机器身份（service-account = 远端身份服务端 M2M 应用 + iam_machines 影子目录）----

// applicationUUIDOf 解析 client_id → application uuid：机器影子行
// attributes.uiam_application_id（RegisterMachine 建行时写入）优先，缺失经
// filter=client_id== 反查（MachineStore 契约冻结无属性回写通道——反查结果
// 不落缓存，管理面低频可接受，§8 批次五裁决）；双 miss → 404。
func (s *Service) applicationUUIDOf(ctx context.Context, clientID string) (string, error) {
	machines, err := s.shadowMachines.List(ctx)
	if err != nil {
		return "", err
	}
	for _, m := range machines {
		if m.ClientID == clientID {
			if id, _ := m.Attributes["uiam_application_id"].(string); id != "" {
				return id, nil
			}
			break
		}
	}
	return s.client.ApplicationUUIDByClientID(ctx, clientID)
}

// RegisterMachine 建 M2M 应用（POST /admv1/applications，app_type=SERVICE +
// grant_types=[client_credentials]；code 缺省 agent- 前缀生成）→ 回填机器影子
// 行（attributes.uiam_application_id）。secret 仅本次返回（远端身份服务端权威）。
func (s *Service) RegisterMachine(ctx context.Context, req *api.MachineRequest) (*api.MachineCredentials, error) {
	if s.shadowMachines == nil {
		return nil, api.ErrNotImplemented
	}
	if req == nil {
		return nil, api.ErrBadRequest
	}
	code := req.ClientID
	if code == "" {
		code = "agent-" + randomHex8()
	}
	name := req.DisplayName
	if name == "" {
		name = code
	}
	resp, err := s.client.CreateApplication(ctx, code, name)
	if err != nil {
		return nil, err
	}
	attrs := map[string]any{}
	for k, v := range req.Attributes {
		attrs[k] = v
	}
	attrs["uiam_application_id"] = resp.ID
	m := &api.Machine{ID: api.NewUUID(), ClientID: resp.ClientID, DisplayName: name,
		Status: api.MachineStatusActive, Tier: req.Tier, Attributes: attrs}
	if err := s.shadowMachines.Create(ctx, m, ""); err != nil {
		return nil, err // 影子失败即失败：目录与 远端身份服务端漂移比拒绝更糟
	}
	return &api.MachineCredentials{Machine: m, ClientSecret: resp.ClientSecret}, nil
}

// RotateMachineSecret 轮换应用密钥（POST /admv1/applications/{id}/reset-secret；
// {id}=application uuid，经影子目录解析）。旧 secret 立即失效。
func (s *Service) RotateMachineSecret(ctx context.Context, clientID string) (string, error) {
	if s.shadowMachines == nil {
		return "", api.ErrNotImplemented
	}
	if clientID == "" {
		return "", api.ErrBadRequest
	}
	appUUID, err := s.applicationUUIDOf(ctx, clientID)
	if err != nil {
		return "", err
	}
	return s.client.ResetApplicationSecret(ctx, appUUID)
}

// SetMachineStatus 停用/启用/退役应用（suspend/activate 端点）。远端身份服务端应用面
// 无退役端点：retired 映射为 suspend（吊销全部令牌，等效断流）+ 影子行标
// retired（本地终态语义保留）；retired 不可逆（影子状态机拦截）。
func (s *Service) SetMachineStatus(ctx context.Context, clientID, status string) error {
	if s.shadowMachines == nil {
		return api.ErrNotImplemented
	}
	if clientID == "" {
		return api.ErrBadRequest
	}
	switch status {
	case api.MachineStatusActive, api.MachineStatusSuspended, api.MachineStatusRetired:
	default:
		return api.ErrBadRequest
	}
	appUUID, err := s.applicationUUIDOf(ctx, clientID)
	if err != nil {
		return err
	}
	if status == api.MachineStatusActive {
		err = s.client.ActivateApplication(ctx, appUUID)
	} else { // suspended | retired → suspend（retired 由影子承载终态语义）
		err = s.client.SuspendApplication(ctx, appUUID)
	}
	if err != nil {
		return err
	}
	return s.shadowMachines.SetStatus(ctx, clientID, status)
}

// LoginMachine client_credentials（POST /oidc/token 按请求凭据即时换发，不
// 缓存）：返回 远端身份服务端 JWT 即 Session.Token；Principal 按 M2M claims 规范由
// Verify 映射（principal_type=machine|agent 一票判别、ID=Identifier=client_id、
// SessionID=jti、tenant_code 参与归属校验）。Tier 请求值仅作提示，权威值以
// 令牌 claims 为准（Verify 阶段映射）。
func (s *Service) LoginMachine(ctx context.Context, req *api.MachineLoginRequest) (*api.Session, error) {
	if req == nil || req.ClientID == "" || req.ClientSecret == "" {
		return nil, api.ErrBadRequest
	}
	token, expiresIn, err := s.client.ClientCredentialsToken(ctx, req.ClientID, req.ClientSecret)
	if err != nil {
		if api.StatusCode(err) == 401 {
			return nil, api.ErrUnauthorized // 不泄露存在性（与 local 同口径）
		}
		return nil, err
	}
	expiry := s.now().Add(time.Hour) // expires_in 缺省按 1 小时兜底
	if expiresIn > 0 {
		expiry = s.now().Add(time.Duration(expiresIn) * time.Second)
	}
	return &api.Session{Token: token, ExpiresAt: expiry, Principal: &api.Principal{
		Identity: api.Identity{ID: req.ClientID, Identifier: req.ClientID, Status: api.StatusNormal},
		Tier:     req.Tier, PrincipalType: api.PrincipalTypeMachine,
	}}, nil
}

// ---- Agent（AIC 登记）----

// RegisterAgent 登记 AIC（POST /admv1/agent-identities）：kit 侧只做格式
// 校验（api.ValidAICFormat 与 local 同一执法）；MachineID 必须命中机器影子
// 目录（解析 application uuid；未命中 → 404 fail-closed，杜绝悬空登记）。
// 段级结构校验与状态初值权威在服务端（§4.8 裁剪）。
func (s *Service) RegisterAgent(ctx context.Context, req *api.AgentRequest) (*api.AgentIdentity, error) {
	if s.shadowMachines == nil {
		return nil, api.ErrNotImplemented
	}
	if req == nil || req.MachineID == "" || !api.ValidAICFormat(req.AIC) {
		return nil, api.ErrBadRequest
	}
	switch req.AICType {
	case api.AICTypeOntology:
		if req.OntologyAIC != "" {
			return nil, api.ErrBadRequest
		}
	case api.AICTypeEntity:
		if !api.ValidAICFormat(req.OntologyAIC) {
			return nil, api.ErrBadRequest
		}
	default:
		return nil, api.ErrBadRequest
	}
	machines, err := s.shadowMachines.List(ctx)
	if err != nil {
		return nil, err
	}
	appUUID := ""
	for _, m := range machines {
		if m.ID == req.MachineID {
			appUUID, _ = m.Attributes["uiam_application_id"].(string)
			break
		}
	}
	if appUUID == "" {
		return nil, api.NewError(404, "uiam: 机器影子目录未命中（先 RegisterMachine）")
	}
	a, err := s.client.RegisterAgentIdentity(ctx, req.AIC, appUUID, req.AICIssuer, req.OntologyAIC)
	if err != nil {
		return nil, err
	}
	// kit 端 MachineID 语义 = OAuth2 载体；远端身份服务端响应只有 application uuid——
	// 回写为请求的 kit machine uuid（目录可寻址）。
	if a != nil {
		a.MachineID = req.MachineID
	}
	return a, nil
}

// GetAgentByAIC 按 AIC 精确查（GET /admv1/agent-identities/aic/{aic}）。
// MachineID 承载 application uuid（无影子反解，§8 批次五裁决）。
func (s *Service) GetAgentByAIC(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	if aic == "" {
		return nil, api.ErrBadRequest
	}
	return s.client.GetAgentByAIC(ctx, aic)
}

func (s *Service) SuspendAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return s.agentAction(ctx, aic, "suspend")
}

func (s *Service) ResumeAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return s.agentAction(ctx, aic, "resume")
}

func (s *Service) RevokeAgent(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	return s.agentAction(ctx, aic, "revoke")
}

// agentAction 先按 AIC 精确查登记 uuid（kit 契约收 AIC，端点收 uuid），再打
// 状态端点。
func (s *Service) agentAction(ctx context.Context, aic, action string) (*api.AgentIdentity, error) {
	if aic == "" {
		return nil, api.ErrBadRequest
	}
	a, err := s.client.GetAgentByAIC(ctx, aic)
	if err != nil {
		return nil, err
	}
	return s.client.AgentIdentityAction(ctx, a.ID, action)
}

// ---- 组织（/admv1/organizations；Create/Update 走 SDK，树/移动/删除直连）----

func orgFromWire(o *organizationWire, tenantCode string) *api.Org {
	out := &api.Org{ID: o.ID, TenantCode: tenantCode, ParentID: o.ParentID,
		Name: o.Name, Code: o.Code, Status: api.OrgStatusActive}
	if o.SortOrder != nil {
		out.SortOrder = *o.SortOrder
	}
	if o.Status != nil && *o.Status != 1 {
		out.Status = api.OrgStatusDisabled
	}
	return out
}

// CreateOrg 建组织（type 固定 DEPARTMENT——kit
// 契约无类型维度，root 亦同（树根由租户开通预置））。
//
// 已知脆弱前提（评审修复 4）：TenantID 是 uuid 型字段，这里却填租户 code 占位
// （cfg.TenantCode）。当前 远端身份服务端 main 的非 system_admin 创建路径不消费该字段、
// 以 X-Tenant-Code 头定租户，故占位值不影响行为；但这依赖"服务端忽略"这一
// 未成文约定——远端身份服务端契约一旦改为校验 uuid 格式或消费该字段，此处会静默错租户，
// 届时须换租户 uuid 或删除该字段传递（DESIGN-EIAM §8 评审修复记录）。
func (s *Service) CreateOrg(ctx context.Context, req *api.OrgRequest) (*api.Org, error) {
	if req == nil || req.Name == "" {
		return nil, api.ErrBadRequest
	}
	if err := s.requireBoundTenant(req.TenantCode); err != nil {
		return nil, err
	}
	sortOrder := req.SortOrder
	resp, err := s.client.CreateOrganization(ctx, &CreateOrganizationRequest{
		TenantID: s.cfg.TenantCode, ParentID: req.ParentID, Type: "DEPARTMENT",
		Code: req.Code, Name: req.Name, SortOrder: &sortOrder,
	})
	if err != nil {
		return nil, err
	}
	return orgFromWire(resp, req.TenantCode), nil
}

// UpdateOrg 改组织（服务端 update 白名单无 code——
// 携带 code 变更 → 400（不支持，§8 批次五裁决）；status active/disabled → 1/0）。
func (s *Service) UpdateOrg(ctx context.Context, orgID string, req *api.OrgUpdate) (*api.Org, error) {
	if orgID == "" || req == nil {
		return nil, api.ErrBadRequest
	}
	if req.Code != nil && *req.Code != "" {
		return nil, api.NewError(400, "uiam: 远端身份服务端组织更新不支持改 code")
	}
	if req.Name == nil && req.SortOrder == nil && req.Status == nil {
		return nil, api.ErrBadRequest
	}
	// 寻址限定（如实声明，评审修复 5）：这里【不做】客户端侧的租户归属校验
	// ——kit 契约 UpdateOrg 无租户参数，做校验需先拉全树定位节点。租户隔离
	// 完全依赖服务端按 X-Tenant-Code 头执法：跨租户 orgID 在服务端被
	// 拒（404/403），kit 端不重复设卡。local 端有 node-lookup 边界，两端强度
	// 不对称，属已知差异（DESIGN-EIAM §8 评审修复记录）。
	in := &UpdateOrganizationRequest{}
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.SortOrder != nil {
		v := *req.SortOrder
		in.SortOrder = &v
	}
	if req.Status != nil {
		v := 1
		if *req.Status != api.OrgStatusActive {
			v = 0
		}
		in.Status = &v
	}
	resp, err := s.client.UpdateOrganization(ctx, orgID, in)
	if err != nil {
		return nil, err
	}
	return orgFromWire(resp, s.cfg.TenantCode), nil
}

// MoveOrg 移动组织（POST /admv1/organizations/{childId}/move；环检测在服务端）。
// kit 契约无租户参数，租户隔离由 X-Tenant-Code 头承载。
func (s *Service) MoveOrg(ctx context.Context, orgID, newParentID string) (*api.Org, error) {
	if orgID == "" {
		return nil, api.ErrBadRequest
	}
	if err := s.client.MoveOrganization(ctx, orgID, newParentID); err != nil {
		return nil, err
	}
	tree, err := s.listOrgsFlatten(ctx, s.cfg.TenantCode)
	if err != nil {
		return nil, err
	}
	for _, o := range tree {
		if o.ID == orgID {
			return o, nil
		}
	}
	return nil, api.ErrNotFound
}

// DeleteOrg 删组织（DELETE /admv1/organizations/{id}；叶子约束在服务端）。
func (s *Service) DeleteOrg(ctx context.Context, orgID string) error {
	if orgID == "" {
		return api.ErrBadRequest
	}
	return s.client.DeleteOrganization(ctx, orgID)
}

// ListOrgs 平铺组织（GET /admv1/organizations/tree 裸数组 → DFS 拍平；树由
// 前端拼装，与 local 语义一致）。
func (s *Service) ListOrgs(ctx context.Context, tenantCode string) ([]*api.Org, error) {
	if err := s.requireBoundTenant(tenantCode); err != nil {
		return nil, err
	}
	return s.listOrgsFlatten(ctx, tenantCode)
}

// listOrgsFlatten 拉取组织树并 DFS 拍平；OrgTree 失败时如实向上传播错误
// （不吞成空列表——空树与"读失败"对调用方是两种语义，评审修复 3）。
func (s *Service) listOrgsFlatten(ctx context.Context, tenantCode string) ([]*api.Org, error) {
	nodes, err := s.client.OrgTree(ctx)
	if err != nil {
		return nil, err
	}
	out := []*api.Org{}
	var walk func(n orgTreeNode)
	walk = func(n orgTreeNode) {
		o := &api.Org{ID: n.ID, TenantCode: tenantCode, ParentID: n.ParentID,
			Name: n.Name, Code: n.Code, Status: api.OrgStatusActive}
		if n.SortOrder != nil {
			o.SortOrder = *n.SortOrder
		}
		if n.Status != nil && *n.Status != 1 {
			o.Status = api.OrgStatusDisabled
		}
		out = append(out, o)
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return out, nil
}

// SetOrgMembers/ListOrgMembers 恒 501：服务端的成员挂载/移除端点
// （POST/DELETE /admv1/organizations/{orgId}/members/{membershipId}）当前收
// 内部 Long id（toLongOrNull 解析）且依赖空间上下文，与 MembershipResp 的
// uuid-only 外部契约冲突——kit 不以易碎寻址接入，待服务端契约修整后开面
// （DESIGN-EIAM §8 批次五裁决）。
func (s *Service) SetOrgMembers(context.Context, string, []string) error {
	return api.ErrNotImplemented
}

func (s *Service) ListOrgMembers(context.Context, string) ([]api.OrgMember, error) {
	return nil, api.ErrNotImplemented
}
