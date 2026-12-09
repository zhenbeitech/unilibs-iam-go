package uiam_test

// 跨引擎契约套件（TCK）的 uiam 执行位（对齐 Kotlin 侧 uiam TCK 契约系：契约
// 套件对真实服务端的执行行）。套件本体在 iam/contract 包，与 local 行跑同一批断言。
//
// 本文件两个执行行共用同一套 fixture 组装（uiamContractSite/uiamContractFixture）：
//
//   - TestContractUIAMExecutionSite：对真实服务端执行。环境门控（三件套，
//     对齐 Kotlin assumption 门控 UIAM_BASE_URL/UIAM_S2S_CLIENT_ID/SECRET 的
//     非假绿语义——缺任一即显式 t.Skip，报告可见 skip，绝不以桩替跑伪造绿）：
//
//	UIAM_BASE_URL           服务根地址（必填开关）
//	UIAM_TENANT_CODE        本系统租户编码（Verify 归属校验 + 管理面携带）
//	UIAM_S2S_CLIENT_ID      S2S 服务应用（建号/改密管理面）
//	UIAM_S2S_CLIENT_SECRET  同上
//
//     场景素材（可选，未配置时对应子用例显式 skip，非假绿）：
//
//	UIAM_TCK_MFA_IDENTIFIER/PASSWORD/CODE    MFA 门用例（须为 MFA 已 enroll
//	                                        的真实账号 + 当前动态码）
//	UIAM_TCK_TENANT_IDENTIFIER/PASSWORD/
//	TENANT_CODE                              租户选择门用例（须为持多条活跃
//	                                        成员关系的真实账号）
//
//   - TestContractUIAMRowWiringSmoke：对既有 httptest 桩的装配冒烟——证明
//     上一行的 fixture 装配（New/SetStatus/缺席声明）不是永不执行的死代码；
//     MFA/租户选择场景置 SkipReason（桩的门是服务级全局开关，按账号 enrol 的
//     行为分支只属真实服务端行）。
//
// 本仓测试环境无真实服务端（CI 可选档约束），真实行缺省整体跳过；消费方
// 项目配置环境后原样可跑。服务级行落真实数据：用例标识一律 tck- 前缀随机
// 后缀隔离（CI 可选档的既定代价，对齐 Kotlin 侧 TCK 注记）。

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"

	uiam "code.zhenbei.tech/unilibs/iam-uiam/uiam"
	"code.zhenbei.tech/unilibs/iam/contract"
)

// uiamContractSite 组装 uiam 执行位的被测体：影子目录（sqlite 内存库）+
// uiam.Service + 禁用执法钩子（uiam 的强制下线执法点在影子投影的行状态）。
func uiamContractSite(t *testing.T, cfg uiam.Config) *contract.Site {
	t.Helper()
	shadow := newShadowStore(t)
	svc, err := uiam.NewService(cfg, shadow)
	if err != nil {
		t.Fatalf("new uiam service: %v", err)
	}
	return &contract.Site{
		Service: svc,
		SetStatus: func(t *testing.T, identityID, status string) {
			t.Helper()
			if err := shadow.Update(context.Background(), identityID, map[string]any{"status": status}); err != nil {
				t.Fatalf("set status %q: %v", status, err)
			}
		},
	}
}

// uiamContractFixture 声明 uiam 执行位的能力面（真实行与冒烟行同源，防两行
// 声明漂移）：角色治理/两条外部身份信任缝为结构性缺席（权威在外部 远端身份服务端，
// 锁死 501）；Logout 无本地吊销（远端身份服务端 JWT，jti 黑名单在服务端）。
func uiamContractFixture(name string, newSite func(t *testing.T) *contract.Site, mfa *contract.MFAScenario, tenantSel *contract.TenantSelectionScenario) *contract.Fixture {
	return &contract.Fixture{
		Name:                    name,
		New:                     newSite,
		SupportsRoleGovernance:  false,
		SupportsExchangeSession: false,
		SupportsEnsureIdentity:  false,
		LogoutRevokes:           false,
		MFA:                     mfa,
		TenantSelection:         tenantSel,
	}
}

// TestContractUIAMExecutionSite：同一契约断言由 uiam.Service 对真实服务端执行
// （第二执行位）。local 行见 local/contract_test.go（进程内恒跑）。
func TestContractUIAMExecutionSite(t *testing.T) {
	var missing []string
	for _, k := range []string{"UIAM_BASE_URL", "UIAM_TENANT_CODE", "UIAM_S2S_CLIENT_ID", "UIAM_S2S_CLIENT_SECRET"} {
		if strings.TrimSpace(os.Getenv(k)) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Skipf("远端身份服务端契约行环境未配置（%s）——显式跳过，非假绿；配置后对真实服务端执行同一断言",
			strings.Join(missing, ", "))
	}

	mfa := &contract.MFAScenario{
		Identifier: os.Getenv("UIAM_TCK_MFA_IDENTIFIER"),
		Password:   os.Getenv("UIAM_TCK_MFA_PASSWORD"),
		Code:       os.Getenv("UIAM_TCK_MFA_CODE"),
	}
	if mfa.Identifier == "" || mfa.Password == "" || mfa.Code == "" {
		mfa.SkipReason = "UIAM_TCK_MFA_IDENTIFIER/UIAM_TCK_MFA_PASSWORD/UIAM_TCK_MFA_CODE 未全部配置（MFA 门用例需 MFA 已 enroll 的真实账号与当前动态码）"
	}
	tenant := &contract.TenantSelectionScenario{
		Identifier: os.Getenv("UIAM_TCK_TENANT_IDENTIFIER"),
		Password:   os.Getenv("UIAM_TCK_TENANT_PASSWORD"),
		TenantCode: os.Getenv("UIAM_TCK_TENANT_CODE"),
	}
	if tenant.Identifier == "" || tenant.Password == "" || tenant.TenantCode == "" {
		tenant.SkipReason = "UIAM_TCK_TENANT_IDENTIFIER/UIAM_TCK_TENANT_PASSWORD/UIAM_TCK_TENANT_CODE 未全部配置（租户选择门用例需持多条活跃成员关系的真实账号）"
	}

	base := uiam.Config{
		BaseURL:      strings.TrimSpace(os.Getenv("UIAM_BASE_URL")),
		TenantCode:   strings.TrimSpace(os.Getenv("UIAM_TENANT_CODE")),
		ClientID:     strings.TrimSpace(os.Getenv("UIAM_S2S_CLIENT_ID")),
		ClientSecret: strings.TrimSpace(os.Getenv("UIAM_S2S_CLIENT_SECRET")),
	}
	contract.RunServiceSuite(t, uiamContractFixture("uiam",
		func(t *testing.T) *contract.Site { return uiamContractSite(t, base) }, mfa, tenant))
}

// TestContractUIAMRowWiringSmoke：真实行的装配冒烟——用同一 fixture 组装对
// httptest 桩执行全套件，证明环境门控行的 New/SetStatus/缺席声明链路可执行
// （不是永不运行的死装配）。这不是真实服务端行的替跑：MFA/租户选择行为分支
// 显式 SkipReason（桩的门是服务级开关，无按账号 enrol），双执行位达标仍以
// 真实行（配置 UIAM_* 后）为准。
func TestContractUIAMRowWiringSmoke(t *testing.T) {
	stub := newStubUIAM(t)
	cfg := stub.config()
	mfa := &contract.MFAScenario{SkipReason: "冒烟行不驱动 MFA 门（桩为服务级开关，无按账号 enrol；行为分支见真实服务端行）"}
	tenant := &contract.TenantSelectionScenario{SkipReason: "冒烟行不驱动租户选择门（同上）"}
	contract.RunServiceSuite(t, uiamContractFixture("uiam-smoke",
		func(t *testing.T) *contract.Site { return uiamContractSite(t, cfg) }, mfa, tenant))
}
