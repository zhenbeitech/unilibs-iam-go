package uiam

// 审计与 PII 揭示面的 uiam 实现（2026-10 审计批次）：方法恒定义
//（svc.(api.AuditService) / svc.(api.PiiRevealService) 断言恒成功），但
// uiam 模式恒 501——审计与 PII 留痕的权威在 远端身份服务端平台侧（/admv1 面的自家
// 审计管道），kit 的本地落库面（iam_audit_logs / iam_pii_reveal_logs）是
// local 形态的交付物；uiam 部署下宿主需要本地留痕时可直接自用
// localiam.NewGormAuditSink / localiam.NewGormPiiRevealLogStore（存储契约面
// api.AuditSink / api.PiiRevealLogStore 不经 Service 亦可装配）。
//
// 对齐 Kotlin uiam 形态的能力缺席语义：不静默降级、不伪装掩码——调用方
// 以 errors.Is(err, api.ErrNotImplemented) 判缺席后自行降级。

import (
	"context"

	api "code.zhenbei.tech/unilibs/iam/api"
)

var _ api.AuditService = (*Service)(nil)
var _ api.PiiRevealService = (*Service)(nil)

// RecordAudit 恒 501（uiam 模式审计权威在 远端身份服务端平台侧，kit 不代落库）。
func (s *Service) RecordAudit(context.Context, *api.AuditEvent) error {
	return api.ErrNotImplemented
}

// RevealPii 恒 501（uiam 模式 PII 揭示与留痕权威在 远端身份服务端平台侧；能力缺席
// 与「在位无权 403」分开——本形态只有缺席一种）。
func (s *Service) RevealPii(context.Context, *api.Principal, *api.PiiRevealEvent, string) (string, error) {
	return "", api.ErrNotImplemented
}
