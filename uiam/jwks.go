package uiam

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// jwtSkew 是 exp 校验允许的时钟偏差。
const jwtSkew = 60 * time.Second

// JWTVerifier 用 远端身份服务端的 JWKS 端点做 RS256 本地验签：
// kid→公钥进程内缓存；未知 kid 重拉 JWKS（容忍轮换窗口，最多 2 轮）；
// 只认 RS256；exp 带 60s 偏差；iss/aud 不校验（租户归属由 tenant_code claim 兜底）。
type JWTVerifier struct {
	jwksURL string
	client  *http.Client

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey
}

func NewJWTVerifier(jwksURL string, client *http.Client) *JWTVerifier {
	if client == nil {
		client = http.DefaultClient
	}
	return &JWTVerifier{jwksURL: jwksURL, client: client, keys: map[string]*rsa.PublicKey{}}
}

func invalid(msg string) error { return api.NewError(401, "uiam: 无效令牌："+msg) }

// Verify 验签并返回 claims；任何失败一律 401 形态的 api.Error。
func (v *JWTVerifier) Verify(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("不是三段式 JWT")
	}
	var header struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("header 解码失败")
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, invalid("header 不是 JSON")
	}
	if header.Alg != "RS256" {
		return nil, invalid(fmt.Sprintf("仅支持 RS256，实际 %q", header.Alg))
	}
	key, err := v.keyFor(header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, invalid("签名解码失败")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, invalid("签名校验失败")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("payload 解码失败")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, invalid("payload 不是 JSON")
	}
	if exp, ok := claims["exp"].(float64); ok && time.Now().Add(-jwtSkew).After(time.Unix(int64(exp), 0)) {
		return nil, api.NewError(401, "uiam: 令牌已过期")
	}
	return claims, nil
}

// keyFor 取 kid 对应公钥；未命中重拉 JWKS（两轮，覆盖轮换窗口内的 kid 切换）。
func (v *JWTVerifier) keyFor(kid string) (*rsa.PublicKey, error) {
	for attempt := 0; attempt < 2; attempt++ {
		v.mu.Lock()
		key, ok := v.keys[kid]
		v.mu.Unlock()
		if ok {
			return key, nil
		}
		if err := v.refresh(); err != nil {
			return nil, err
		}
	}
	return nil, api.NewError(401, "uiam: 未知签名密钥 kid="+kid)
}

func (v *JWTVerifier) refresh() error {
	resp, err := v.client.Get(v.jwksURL)
	if err != nil {
		return api.NewError(503, "uiam: 拉取 JWKS 失败: "+err.Error())
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return api.NewError(503, fmt.Sprintf("uiam: 拉取 JWKS 失败: http %d", resp.StatusCode))
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return api.NewError(503, "uiam: JWKS 解析失败: "+err.Error())
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) > 4 {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return nil
}
