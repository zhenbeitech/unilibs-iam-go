package uiam_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	uiam "code.zhenbei.tech/unilibs/iam-uiam/uiam"
	api "code.zhenbei.tech/unilibs/iam/api"
)

// 测试用 RSA 密钥 + JWKS 桩服务器：模拟 远端身份服务端的 /oauth2/jwks.json。

type rsaKey struct {
	private *rsa.PrivateKey
	kid     string
}

func newRSAKey(t *testing.T, kid string) *rsaKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}
	return &rsaKey{private: key, kid: kid}
}

func (k *rsaKey) jwksJSON() string {
	return fmt.Sprintf(`{"keys":[{"kid":%q,"kty":"RSA","alg":"RS256","use":"sig","n":%q,"e":%q}]}`,
		k.kid,
		base64.RawURLEncoding.EncodeToString(k.private.PublicKey.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.private.PublicKey.E)).Bytes()),
	)
}

// signToken 用测试密钥签 RS256 JWT，claims 由调用方给定。
func (k *rsaKey) signToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	tok.Header["kid"] = k.kid
	signed, err := tok.SignedString(k.private)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

func validClaims(now time.Time, extra map[string]any) map[string]any {
	claims := map[string]any{
		"sub": "13800138000", "phone": "13800138000", "tenant_code": "example",
		"jti": "jti-1", "exp": float64(now.Add(time.Hour).Unix()), "iat": float64(now.Unix()),
	}
	for k, v := range extra {
		claims[k] = v
	}
	return claims
}

func newJWKSServer(t *testing.T, k *rsaKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(k.jwksJSON()))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newVerifier(t *testing.T, k *rsaKey) *uiam.JWTVerifier {
	t.Helper()
	return uiam.NewJWTVerifier(newJWKSServer(t, k).URL, nil)
}

func TestJWTVerifier(t *testing.T) {
	key := newRSAKey(t, "kid-1")
	v := newVerifier(t, key)
	now := time.Now()

	claims, err := v.Verify(key.signToken(t, validClaims(now, nil)))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims["phone"] != "13800138000" {
		t.Fatalf("claims = %v", claims)
	}

	// 过期（超出 60s 偏差）→ 401。
	expired := validClaims(now, nil)
	expired["exp"] = float64(now.Add(-2 * time.Minute).Unix())
	if _, err := v.Verify(key.signToken(t, expired)); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("expired = %v, want 401", err)
	}
	// 篡改签名 → 401。
	tampered := key.signToken(t, validClaims(now, nil)) + "x"
	if _, err := v.Verify(tampered); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("tampered = %v, want 401", err)
	}
	// 非 RS256 拒绝：构造 HS256 形态。
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": float64(now.Add(time.Hour).Unix())})
	hss, _ := hs.SignedString([]byte("k"))
	if _, err := v.Verify(hss); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("hs256 = %v, want 401", err)
	}
	// kid 轮换：换新钥后旧 kid 失效，重拉 JWKS 后新 kid 可验。
	key2 := newRSAKey(t, "kid-2")
	rotating := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(key2.jwksJSON()))
	}))
	defer rotating.Close()
	rv := uiam.NewJWTVerifier(rotating.URL, nil)
	if _, err := rv.Verify(key.signToken(t, validClaims(now, nil))); err == nil || api.StatusCode(err) != 401 {
		t.Fatalf("stale kid = %v, want 401", err)
	}
	if _, err := rv.Verify(key2.signToken(t, validClaims(now, nil))); err != nil {
		t.Fatalf("rotated kid: %v", err)
	}
}
