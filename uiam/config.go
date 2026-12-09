// Package uiam 是 IAM 的外部 远端身份服务端模式：认证以 远端身份服务端为权威（登录透传，远端身份服务端签发的
// JWT 即会话，本地 JWKS RS256 验签），身份目录以宿主存储为读投影（影子目录）。
// 适合已部署 远端身份服务端的环境。
package uiam

import (
	"log"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Config 是 uiam 模式的全部配置；yaml 标签供宿主直接内嵌进自家配置结构。
type Config struct {
	// BaseURL 是 远端身份服务端服务根地址（如 http://localhost:8081）。
	BaseURL string `yaml:"base_url"`
	// TenantCode 是本系统在 远端身份服务端中的租户编码（登录与 S2S 均携带）。Verify 用它
	// 做 token 归属校验（tenant_code 是唯一稳定 join key，租户数据隔离边界由此
	// 承载）；必填——留空即静默关闭归属校验，须显式走逃生门。
	TenantCode string `yaml:"tenant_code"`
	// ClientID/ClientSecret 是 S2S 服务应用（client_credentials），用于管理面：
	// 建号（POST /admv1/users/batch）与重置密码。缺省则仅登录/验签可用，注册/改密报 501。
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	// JwksAppID 是验签取钥的应用 id，缺省取 ClientID。
	JwksAppID string `yaml:"jwks_app_id"`
	// JWKSURL 缺省 {BaseURL}/oauth2/jwks.json?appId={JwksAppID}。
	JWKSURL string `yaml:"jwks_url"`
	// PermissionsCacheTTL 权限码缓存时长，默认 5 分钟。
	PermissionsCacheTTL time.Duration `yaml:"permissions_cache_ttl"`
	// Timeout HTTP 超时，默认 10s。
	Timeout time.Duration `yaml:"timeout"`
	// Logger 接收 uiam 侧告警日志（典型：建号推送失败 WARN——本地投影已写，
	// 待补推自愈）。nil 时取
	// log.Default()；只能编程注入（*log.Logger 不经 yaml 反序列化）。
	Logger *log.Logger
	// InsecureSkipTenantCheck 显式声明"本部署不按 tenant_code 做归属校验"，
	// 允许 TenantCode 留空（向后兼容逃生门：单租户/无租户概念的 远端身份服务端部署）。
	// 静默关闭归属校验正是要堵的洞，故必须显式置 true 才能留空；TenantCode
	// 非空时本字段不改变运行时行为（归属校验照常执行）。
	InsecureSkipTenantCheck bool `yaml:"insecure_skip_tenant_check"`
}

// normalized 补齐默认值并校验必填项。
func (c Config) Normalize() (Config, error) {
	if c.BaseURL == "" {
		return c, api.NewError(500, "iam config: uiam.base_url 必填")
	}
	// 租户归属校验不可被静默关闭：要么配置 tenant_code，要么显式声明跳过。
	if c.TenantCode == "" && !c.InsecureSkipTenantCheck {
		return c, api.NewError(500, "iam config: uiam.tenant_code 必填（或显式 insecure_skip_tenant_check=true 声明不做归属校验）")
	}
	if c.JwksAppID == "" {
		c.JwksAppID = c.ClientID
	}
	if c.JWKSURL == "" {
		c.JWKSURL = c.BaseURL + "/oauth2/jwks.json?appId=" + c.JwksAppID
	}
	if c.PermissionsCacheTTL <= 0 {
		c.PermissionsCacheTTL = 5 * time.Minute
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	if c.Logger == nil {
		c.Logger = log.Default()
	}
	return c, nil
}
