package uiam

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// S2S 管理 client_credentials 服务令牌（POST /oidc/token，标准 OAuth
// client_credentials 端点），缓存至到期前 60 秒。
type S2S struct {
	cfg    Config
	hc     *http.Client
	mu     sync.Mutex
	token  string
	expire time.Time
}

func NewS2S(cfg Config, hc *http.Client) *S2S {
	if hc == nil {
		hc = &http.Client{Timeout: cfg.Timeout}
	}
	return &S2S{cfg: cfg, hc: hc}
}

func (s *S2S) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && time.Now().Before(s.expire) {
		return s.token, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.cfg.ClientID},
		"client_secret": {s.cfg.ClientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.BaseURL+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", api.NewError(503, "uiam: 构造 S2S 请求失败: "+err.Error())
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Tenant-Code", s.cfg.TenantCode)
	resp, err := s.hc.Do(req)
	if err != nil {
		return "", api.NewError(503, "uiam: S2S 令牌获取失败: "+err.Error())
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", api.NewError(503, "uiam: S2S 响应读取失败: "+err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapS2SError(resp.StatusCode, raw)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		return "", api.NewError(502, "uiam: S2S 响应缺少 access_token")
	}
	s.token = out.AccessToken
	s.expire = time.Now().Add(time.Duration(out.ExpiresIn)*time.Second - 60*time.Second)
	return s.token, nil
}

func mapS2SError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if status == 401 {
		return api.NewError(401, "uiam: S2S 凭证被拒（检查 client_id/client_secret）: "+msg)
	}
	if status >= 500 {
		return api.NewError(503, fmt.Sprintf("uiam: S2S http %d: %s", status, msg))
	}
	return api.NewError(status, "uiam: S2S: "+msg)
}

// ImportUser 是建号批量导入（POST /admv1/users/batch）的单条载荷；external_id 是幂等键。
type ImportUser struct {
	Username    string `json:"username"`
	ExternalID  string `json:"external_id"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
	Phone       string `json:"phone,omitempty"`
	MemberType  string `json:"member_type,omitempty"` // STANDARD / EXTERNAL，缺省由 Client 补 EXTERNAL
	Password    string `json:"password,omitempty"`
}
