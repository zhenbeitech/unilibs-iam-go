package uiam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Service 是 uiam 模式的 api.Service 实现。职责切分：
//   - 凭证/认证：远端身份服务端权威——登录透传（远端身份服务端 JWT 即会话令牌）、JWKS 本地验签、
//     密码变更代理到 远端身份服务端；
//   - 身份目录/资料：宿主存储为读投影（影子目录）。影子行在登录/验签时按需补建，
//     缺失永不阻断认证（failure never blocks login）。
//
// 影子行的 Attributes["uiam_user_id"] 记录 远端身份服务端 membership uuid，管理面调用用。
type Service struct {
	cfg      Config
	client   *Client
	verifier *JWTVerifier
	dir      api.IdentityStore

	permMu    sync.Mutex
	permCache map[string]permEntry
	permTTL   time.Duration
	now       func() time.Time

	// EIAM 影子存储（DESIGN-EIAM §4.1 WithShadowStores）：标识目录/机器目录/
	// 成员关系的本地影子写通道（通常复用 local 的 GORM 实现）。nil = 该能力
	// 面的写方法 501（不静默降级——影子缺失会让查询面与 远端身份服务端权威漂移）。
	shadowIdentifiers api.IdentifierStore
	shadowMachines    api.MachineStore
	shadowMembers     api.MemberStore
}

type permEntry struct {
	codes  []string
	expire time.Time
}

// Option 是 uiam.Service 的装配选项（DESIGN-EIAM §4.1；变参保持既有调用点
// NewService(cfg, dir) 源兼容）。
type Option func(*Service)

// WithShadowStores 注入 EIAM 影子写通道（标识/机器/成员三个本地影子 store，
// 通常复用 local 的 GORM 实现；单项 nil = 该能力面 501）。未注入时依赖影子
// 的 EIAM 方法返回 ErrNotImplemented（501），不做"跳过影子继续执行"的静默
// 降级。
func WithShadowStores(identifiers api.IdentifierStore, machines api.MachineStore, members api.MemberStore) Option {
	return func(s *Service) {
		s.shadowIdentifiers = identifiers
		s.shadowMachines = machines
		s.shadowMembers = members
	}
}

// NewService 构造 uiam 模式实现。dir 即影子目录（通常复用 local 的身份存储）。
func NewService(cfg Config, dir api.IdentityStore, opts ...Option) (*Service, error) {
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	svc := &Service{
		cfg:       norm,
		client:    NewClient(norm),
		verifier:  NewJWTVerifier(norm.JWKSURL, nil),
		dir:       dir,
		permCache: map[string]permEntry{},
		permTTL:   norm.PermissionsCacheTTL,
		now:       time.Now,
	}
	for _, opt := range opts {
		opt(svc)
	}
	return svc, nil
}

func (s *Service) Login(ctx context.Context, req *api.LoginRequest) (*api.Session, error) {
	if req.Identifier == "" {
		return nil, api.ErrBadRequest
	}
	res, err := s.client.Login(ctx, req.Identifier, req.Password)
	if err != nil {
		return nil, err
	}
	// 认证中间门：结构化 PendingError 承载中间凭证（宿主 errors.As 取用），
	// 替代裸 401/409——凭证不丢、语义码保留。
	if res.RequiresTenantSelection {
		return nil, &api.PendingError{
			Code:             409,
			Kind:             api.PendingTenantSelection,
			SelectionToken:   res.SelectionToken,
			AvailableTenants: res.AvailableTenants,
		}
	}
	if res.RequiresMFA {
		return nil, &api.PendingError{Code: 401, Kind: api.PendingMFA, MFAToken: res.MFAToken}
	}
	return s.sessionFromLoginResp(ctx, res, req.Identifier)
}

// VerifyMFA 提交 MFA 动态码换真实会话（POST /v1/auth/mfa/verify）。远端身份服务端一次性
// 消费 mfa_token（验证对错都删防重放），
// 验证成功不二次解析权限；成功后与 Login 同尾：影子目录补建 + 过期计算。
// ExchangeSession 在 uiam 模式不支持：凭证权威在外部 远端身份服务端，本地无凭据可代签，
// 外部身份的会话必须经 远端身份服务端登录换取。见 api.Service 的信任模型说明。
func (s *Service) ExchangeSession(context.Context, string) (*api.Session, error) {
	return nil, api.ErrNotImplemented
}

// EnsureIdentity 在 uiam 模式不支持：外部身份的建档与认证权威都在 远端身份服务端侧，
// 本地影子目录不代建外部身份（与 ExchangeSession 同款口径）。见 api.Service
// 的信任缝说明。
func (s *Service) EnsureIdentity(context.Context, *api.EnsureIdentityRequest) (*api.Identity, error) {
	return nil, api.ErrNotImplemented
}

func (s *Service) VerifyMFA(ctx context.Context, mfaToken, code string) (*api.Session, error) {
	if mfaToken == "" || code == "" {
		return nil, api.ErrBadRequest
	}
	res, err := s.client.VerifyMFA(ctx, mfaToken, code)
	if err != nil {
		return nil, err
	}
	// 二次验证响应与登录同形；身份标识优先 phone（与 Verify 的 claim 优先序一致）。
	identifier := res.User.Phone
	if identifier == "" {
		identifier = res.User.Username
	}
	if identifier == "" {
		return nil, api.NewError(401, "uiam: MFA 响应缺少身份标识（phone/username）")
	}
	return s.sessionFromLoginResp(ctx, res, identifier)
}

// SelectTenant 多租户选择登录：SelectionToken 免密路径（远端身份服务端强制携带
// Identifier）或密码重登路径，换目标租户的真实会话（POST /v1/login/select-tenant，
// selectionToken 一次性消费）。成功后与 Login 同尾：影子目录补建 + 过期计算。
func (s *Service) SelectTenant(ctx context.Context, req *api.SelectTenantRequest) (*api.Session, error) {
	if req == nil || req.TenantCode == "" {
		return nil, api.ErrBadRequest
	}
	// 两条路径二选一：免密（SelectionToken+Identifier）或重登（Identifier+Password）。
	if req.SelectionToken == "" && (req.Identifier == "" || req.Password == "") {
		return nil, api.ErrBadRequest
	}
	res, err := s.client.SelectTenant(ctx, req)
	if err != nil {
		return nil, err
	}
	identifier := req.Identifier
	if identifier == "" {
		identifier = res.User.Phone
		if identifier == "" {
			identifier = res.User.Username
		}
	}
	return s.sessionFromLoginResp(ctx, res, identifier)
}

// sessionFromLoginResp 是 Login/VerifyMFA/SelectTenant 共用的会话收尾：影子行
// 补建（缺失不阻断登录）+ 按响应 expires_in 计算过期。
func (s *Service) sessionFromLoginResp(ctx context.Context, res *LoginResult, identifier string) (*api.Session, error) {
	rec, err := s.ensureShadow(ctx, &res.User, identifier)
	if err != nil {
		return nil, err
	}
	expiry := s.now().Add(time.Hour)
	if res.ExpiresIn > 0 {
		expiry = s.now().Add(time.Duration(res.ExpiresIn) * time.Second)
	}
	return &api.Session{
		Token:     res.AccessToken,
		ExpiresAt: expiry,
		Principal: &api.Principal{Identity: rec.Identity},
	}, nil
}

// Verify：JWKS 验签 → tenant_code 归属校验 → 影子目录定位（缺失按 claims 补建）→
// 权限码（claims 优先，缺省查 /v1/user/permissions，失败关闭）。
func (s *Service) Verify(ctx context.Context, token string) (*api.Principal, error) {
	claims, err := s.verifier.Verify(token)
	if err != nil {
		return nil, err
	}
	// 租户归属校验：配置了 TenantCode 时，claim 缺失按归属不明处理（与不符
	// 同样拒绝）——校验不可被 claim 缺失静默绕过；未配置租户（显式逃生门）
	// 才不做校验。
	if s.cfg.TenantCode != "" && claimString(claims, "tenant_code") != s.cfg.TenantCode {
		return nil, api.ErrForbidden
	}
	// 机器会话分流（DESIGN-EIAM §5 Principal 扩展映射）：M2M 令牌不走影子
	// 目录/成员校验（停用执法在 远端身份服务端签发侧 + jti 拉黑 + 应用 suspend 即时
	// 断流），按 claims 直接映射。agent 令牌同走机器分支（claim 透传，判别
	// 点在 principalTypeOfClaims）。
	pt := principalTypeOfClaims(claims)
	if pt == api.PrincipalTypeMachine || pt == api.PrincipalTypeAgent {
		return s.verifyMachineClaims(claims)
	}
	identifier := claimString(claims, "phone")
	if identifier == "" {
		identifier = claimString(claims, "sub")
	}
	if identifier == "" {
		return nil, api.NewError(401, "uiam: 令牌缺少身份标识（phone/sub）")
	}
	rec, err := s.dir.GetByIdentifier(ctx, identifier)
	if errors.Is(err, api.ErrNotFound) {
		rec, err = s.createShadow(ctx, &UserInfo{
			UserID:   claimString(claims, "user_id"),
			Username: claimString(claims, "sub"),
			Phone:    claimString(claims, "phone"),
			Email:    claimString(claims, "email"),
		}, identifier)
	}
	if err != nil {
		return nil, err
	}
	if rec.Status != api.StatusNormal {
		// 本地投影的停用是强制下线的执法点。
		return nil, api.ErrForbidden
	}
	codes, err := s.resolvePermissions(ctx, token, claims)
	if err != nil {
		return nil, err
	}
	return &api.Principal{
		Identity:        rec.Identity,
		SessionID:       claimString(claims, "jti"),
		PermissionCodes: codes,
		// EIAM 扩展字段（DESIGN-EIAM §5）：tier 按 远端身份服务端 claim 映射（system→
		// platform；workspace 且 space_code 非空→workspace；其余含缺失→
		// enterprise——远端身份服务端单租户绑定，用户会话即企业上下文）；DataScope
		// 不进 JWT → uiam 模式恒空（= all，文档化差异）。
		Tier:       tierOfClaims(claims),
		TenantCode: claimString(claims, "tenant_code"),
		DataScope:  "",
	}, nil
}

// principalTypeOfClaims 按 M2M claims 规范一票判别（DESIGN-EIAM §5，对齐
// Kotlin PrincipalType 三值）：principal_type=machine|agent → 原值透传
// （agent 是挂 active 登记行的升级变体，Principal 上留 agent 痕迹供消费方
// 做 agent 专属策略/审计，仍落机器语义）；缺失时回退"有 client_id 且无
// user_id 即机器"；其余（含人类令牌）→ 空（= user，内核语义）。
func principalTypeOfClaims(claims map[string]any) string {
	switch claimString(claims, "principal_type") {
	case api.PrincipalTypeMachine:
		return api.PrincipalTypeMachine
	case api.PrincipalTypeAgent:
		return api.PrincipalTypeAgent
	}
	if claimString(claims, "client_id") != "" && claimString(claims, "user_id") == "" {
		return api.PrincipalTypeMachine
	}
	return ""
}

// tierOfClaims 是 远端身份服务端用户令牌的 tier claim → kit Tier 映射（§5 LoginInTier
// 行）。仅用于用户会话：远端身份服务端单租户绑定，用户登录即企业上下文，故缺失也归
// enterprise 是【有意落地】的宽松缺省。
func tierOfClaims(claims map[string]any) string {
	switch claimString(claims, "tier") {
	case "system":
		return string(api.TierPlatform)
	case "workspace":
		if claimString(claims, "space_code") != "" {
			return string(api.TierWorkspace)
		}
		return string(api.TierEnterprise)
	default: // 含 "tenant" 与缺失：远端身份服务端用户会话即企业上下文
		return string(api.TierEnterprise)
	}
}

// tierOfMachineClaims 是机器令牌的 tier 映射（评审修复 6）：与用户会话不同，
// 机器令牌【缺失/不认识 → 空串 fail-closed】——与 local 端 LoginMachine 的
// "tier 未显式配置则空、RequireTier 拒绝"对偶，避免宿主在两端得到相反的受众
// 判定（uiam 端若缺省 enterprise，RequireTier(enterprise) 将恒过）。仅显式
// claim 得到受众：system→platform；workspace+space_code→workspace；tenant→
// enterprise。workspace 无 space_code 视为不认识（不猜）。
func tierOfMachineClaims(claims map[string]any) string {
	switch claimString(claims, "tier") {
	case "system":
		return string(api.TierPlatform)
	case "workspace":
		if claimString(claims, "space_code") != "" {
			return string(api.TierWorkspace)
		}
		return ""
	case "tenant":
		return string(api.TierEnterprise)
	default:
		return ""
	}
}

// verifyMachineClaims 是机器令牌的 Verify 分支：Principal.ID/Identifier =
// client_id claim（缺省 sub），SessionID=jti，Tier 按机器映射（缺失→空串
// fail-closed，见 tierOfMachineClaims），PrincipalType 按 claim 透传
// （machine|agent）；权限码只取 permissions claim（机器令牌无
// /v1/user/permissions 面），缺省空集。
func (s *Service) verifyMachineClaims(claims map[string]any) (*api.Principal, error) {
	clientID := claimString(claims, "client_id")
	if clientID == "" {
		clientID = claimString(claims, "sub")
	}
	if clientID == "" {
		return nil, api.NewError(401, "uiam: 机器令牌缺少身份标识（client_id/sub）")
	}
	codes := codesFromClaim(claims["permissions"])
	if codes == nil {
		codes = []string{}
	}
	return &api.Principal{
		Identity:        api.Identity{ID: clientID, Identifier: clientID, Status: api.StatusNormal},
		SessionID:       claimString(claims, "jti"),
		PermissionCodes: codes,
		Tier:            tierOfMachineClaims(claims),
		TenantCode:      claimString(claims, "tenant_code"),
		// claim 透传（machine|agent）：与 local 端 LoginMachine 的升级签发
		// 同款三值口径；兜底 machine（本函数只在机器分流命中后被调用）。
		PrincipalType: func() string {
			if pt := principalTypeOfClaims(claims); pt != "" {
				return pt
			}
			return api.PrincipalTypeMachine
		}(),
	}, nil
}

func (s *Service) Logout(ctx context.Context, token string) error {
	err := s.client.Logout(ctx, token)
	// 幂等：令牌在 远端身份服务端侧已失效视同登出成功。
	if err != nil && api.StatusCode(err) == 401 {
		return nil
	}
	return err
}

// Register 写序——先落本地投影
// （identity uuid 即 远端身份服务端 external_id 幂等键，uuid 由投影侧生成是结构约束），
// 投影 created 后才推 远端身份服务端；推送失败仅告警不阻断，由下次注册重推/同步补推自愈。
func (s *Service) Register(ctx context.Context, req *api.RegisterRequest) (*api.Identity, error) {
	if req.Identifier == "" || req.Password == "" {
		return nil, api.ErrBadRequest
	}
	id := api.NewUUID()
	attrs := map[string]any{}
	for k, v := range req.Attributes {
		attrs[k] = v
	}
	rec := &api.Record{Identity: api.Identity{
		ID: id, Identifier: req.Identifier, DisplayName: req.DisplayName,
		Email: req.Email, Phone: req.Phone, Avatar: req.Avatar,
		Status: api.StatusNormal, Attributes: attrs,
	}}
	if err := s.dir.Create(ctx, rec); err != nil {
		if !errors.Is(err, api.ErrConflict) {
			return nil, err
		}
		// 本地唯一键冲突：既有行未关联 远端身份服务端（历史推送悬挂）→ 以既有 uuid 作
		// external_id 重推收敛并返回既有身份（"标识命中即并入"，同时化解
		// 悬挂后重试恒 409 的卡死）；已关联 → 真·重名注册，409。
		existing, gerr := s.dir.GetByIdentifier(ctx, req.Identifier)
		if gerr != nil {
			return nil, gerr
		}
		if uid, _ := existing.Attributes["uiam_user_id"].(string); uid != "" {
			return nil, api.ErrConflict
		}
		s.pushNewUser(ctx, existing, req)
		out := existing.Identity
		return &out, nil
	}
	s.pushNewUser(ctx, rec, req)
	out := rec.Identity
	return &out, nil
}

// AssignRoles/ListRoleNames：uiam 模式不做本地角色治理——角色归属与治理在
// 远端身份服务端侧（roles API 集成为 roadmap），权限码来自 JWT permissions claim 或
// GET /v1/user/permissions。"无角色治理的部署返回空集/不支持，不视为错误"
// 的软依赖口径，这里以
// ErrNotImplemented 显式表达，宿主不应也不需要在本侧写角色。
func (s *Service) AssignRoles(ctx context.Context, identityID string, roleNames []string) error {
	return api.ErrNotImplemented
}

func (s *Service) ListRoleNames(ctx context.Context, identityID string) ([]string, error) {
	return nil, api.ErrNotImplemented
}

// pushNewUser 推送建号到 远端身份服务端（服务端建号幂等语义）：
// 失败仅 WARN 绝不向上抛——本地投影已写，下次同步/补推自愈；条目状态 EXISTED
// 视同成功；拿到 membership_id 即回填影子行 uiam_user_id。
func (s *Service) pushNewUser(ctx context.Context, rec *api.Record, req *api.RegisterRequest) {
	membershipID, err := s.client.BatchImportUser(ctx, ImportUser{
		Username:    req.Identifier,
		ExternalID:  rec.ID,
		DisplayName: req.DisplayName,
		Email:       req.Email,
		Phone:       req.Phone,
		Password:    req.Password,
	})
	if err != nil {
		s.cfg.Logger.Printf("[uiam] identity 推送失败(本地投影已写,下次同步/补推自愈): identifier=%s external_id=%s 原因=%v",
			req.Identifier, rec.ID, err)
		return
	}
	if membershipID == "" {
		return
	}
	merged := map[string]any{}
	for k, v := range rec.Attributes {
		merged[k] = v
	}
	merged["uiam_user_id"] = membershipID
	rec.Attributes = merged
	if err := s.dir.Update(ctx, rec.ID, map[string]any{"attributes": merged}); err != nil {
		s.cfg.Logger.Printf("[uiam] uiam_user_id 回填失败(待补推自愈): identity=%s membership=%s 原因=%v",
			rec.ID, membershipID, err)
	}
}

func (s *Service) Count(ctx context.Context) (int64, error) {
	return s.dir.Count(ctx)
}

func (s *Service) Get(ctx context.Context, identityID string) (*api.Identity, error) {
	rec, err := s.dir.Get(ctx, identityID)
	if err != nil {
		return nil, err
	}
	out := rec.Identity
	return &out, nil
}

func (s *Service) GetByIdentifier(ctx context.Context, identifier string) (*api.Identity, error) {
	rec, err := s.dir.GetByIdentifier(ctx, identifier)
	if err != nil {
		return nil, err
	}
	out := rec.Identity
	return &out, nil
}

func (s *Service) ListByIDs(ctx context.Context, identityIDs []string) ([]*api.Identity, error) {
	recs, err := s.dir.ListByIDs(ctx, identityIDs)
	if err != nil {
		return nil, err
	}
	out := make([]*api.Identity, 0, len(recs))
	for _, rec := range recs {
		identity := rec.Identity
		out = append(out, &identity)
	}
	return out, nil
}

// UpdateProfile 只落影子目录：昵称/头像等展示性资料由宿主管理，不回写 远端身份服务端。
func (s *Service) UpdateProfile(ctx context.Context, identityID string, req *api.UpdateProfileRequest) (*api.Identity, error) {
	fields := map[string]any{}
	if req.DisplayName != nil {
		fields["display_name"] = *req.DisplayName
	}
	if req.Email != nil {
		fields["email"] = *req.Email
	}
	if req.Phone != nil {
		fields["phone"] = *req.Phone
	}
	if req.Avatar != nil {
		fields["avatar"] = *req.Avatar
	}
	if req.Attributes != nil {
		rec, err := s.dir.Get(ctx, identityID)
		if err != nil {
			return nil, err
		}
		merged := map[string]any{}
		for k, v := range rec.Attributes {
			merged[k] = v
		}
		for k, v := range req.Attributes {
			merged[k] = v
		}
		fields["attributes"] = merged
	}
	if len(fields) == 0 {
		return s.Get(ctx, identityID)
	}
	if err := s.dir.Update(ctx, identityID, fields); err != nil {
		return nil, err
	}
	return s.Get(ctx, identityID)
}

// ChangePassword：先拿旧密码到 远端身份服务端登录一次完成校验，再走管理面重置
// （远端身份服务端的自助改密端点未纳入本集成，副作用是会多一条自动过期的 远端身份服务端会话）。
func (s *Service) ChangePassword(ctx context.Context, identityID string, req *api.ChangePasswordRequest) error {
	if req.NewPassword == "" {
		return api.ErrBadRequest
	}
	rec, err := s.dir.Get(ctx, identityID)
	if err != nil {
		return err
	}
	if _, err := s.client.Login(ctx, rec.Identifier, req.OldPassword); err != nil {
		return err
	}
	return s.resetPasswordFor(ctx, rec, req.NewPassword)
}

func (s *Service) ResetPassword(ctx context.Context, identityID, newPassword string) error {
	if newPassword == "" {
		return api.ErrBadRequest
	}
	rec, err := s.dir.Get(ctx, identityID)
	if err != nil {
		return err
	}
	return s.resetPasswordFor(ctx, rec, newPassword)
}

func (s *Service) resetPasswordFor(ctx context.Context, rec *api.Record, newPassword string) error {
	userID, err := s.resolveUIAMUserID(ctx, rec)
	if err != nil {
		return err
	}
	return s.client.ResetPassword(ctx, userID, newPassword)
}

// resolveUIAMUserID 取远端身份服务端 membership uuid：优先影子行里缓存的 uiam_user_id，
// 否则按 external_id（=本地 uuid）反查并回写缓存。
func (s *Service) resolveUIAMUserID(ctx context.Context, rec *api.Record) (string, error) {
	if id, _ := rec.Attributes["uiam_user_id"].(string); id != "" {
		return id, nil
	}
	id, err := s.client.FindUserIDByFilter(ctx, rec.ID)
	if err != nil {
		return "", err
	}
	merged := map[string]any{}
	for k, v := range rec.Attributes {
		merged[k] = v
	}
	merged["uiam_user_id"] = id
	if err := s.dir.Update(ctx, rec.ID, map[string]any{"attributes": merged}); err != nil {
		return "", err
	}
	return id, nil
}

// ensureShadow 按 identifier 定位/补建影子行；远端身份服务端权威，缺失不阻断登录。
func (s *Service) ensureShadow(ctx context.Context, u *UserInfo, identifier string) (*api.Record, error) {
	rec, err := s.dir.GetByIdentifier(ctx, identifier)
	if err == nil {
		return rec, nil
	}
	if !errors.Is(err, api.ErrNotFound) {
		return nil, err
	}
	return s.createShadow(ctx, u, identifier)
}

func (s *Service) createShadow(ctx context.Context, u *UserInfo, identifier string) (*api.Record, error) {
	displayName := u.Nickname
	if displayName == "" {
		displayName = u.Username
	}
	rec := &api.Record{Identity: api.Identity{
		ID:          api.NewUUID(),
		Identifier:  identifier,
		DisplayName: displayName,
		Email:       u.Email,
		Phone:       u.Phone,
		Avatar:      u.Avatar,
		Status:      api.StatusNormal,
		Attributes:  map[string]any{"uiam_user_id": u.UserID},
	}}
	if err := s.dir.Create(ctx, rec); err != nil {
		if !errors.Is(err, api.ErrConflict) {
			return nil, err
		}
		// 并发补建撞唯一键：退回读取。
		return s.dir.GetByIdentifier(ctx, identifier)
	}
	return rec, nil
}

// resolvePermissions：JWT permissions claim 优先；缺省查 远端身份服务端，5 分钟缓存、失败关闭。
func (s *Service) resolvePermissions(ctx context.Context, token string, claims map[string]any) ([]string, error) {
	if raw, ok := claims["permissions"]; ok {
		if codes := codesFromClaim(raw); codes != nil {
			return codes, nil
		}
	}
	key := digest(token)
	s.permMu.Lock()
	entry, ok := s.permCache[key]
	s.permMu.Unlock()
	if ok && s.now().Before(entry.expire) {
		return entry.codes, nil
	}
	codes, err := s.client.Permissions(ctx, token)
	if err != nil {
		// fail-closed：权限面不可用时拒绝，而不是放行。
		return nil, api.NewError(403, "uiam: 权限解析失败，已拒绝（fail-closed）")
	}
	if codes == nil {
		codes = []string{}
	}
	s.permMu.Lock()
	s.permCache[key] = permEntry{codes: codes, expire: s.now().Add(s.permTTL)}
	s.permMu.Unlock()
	return codes, nil
}

func claimString(claims map[string]any, key string) string {
	if v, ok := claims[key].(string); ok {
		return v
	}
	return ""
}

// codesFromClaim 支持 []string、[]any(string) 与 []any({code}) 三种形态；非列表返回 nil。
func codesFromClaim(raw any) []string {
	switch list := raw.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			switch v := item.(type) {
			case string:
				out = append(out, v)
			case map[string]any:
				if code, ok := v["code"].(string); ok && code != "" {
					out = append(out, code)
				}
			}
		}
		return out
	}
	return nil
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
