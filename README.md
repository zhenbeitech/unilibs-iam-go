# unilibs-iam-go

> Part of the [unilibs](https://github.com/zhenbeitech) family.

**Remote IAM adapter for the unilibs Go kit.** This repository hosts the
`uiam` package: an external identity-service implementation of
`code.zhenbei.tech/unilibs/iam`'s `api.Service` contract, plus JWKS-based
local JWT verification and S2S machine-token management. Authentication is
delegated to the remote identity server (login pass-through — the JWT it
issues is the session token, verified locally against its JWKS endpoint), the
identity directory becomes a read projection of host storage (the shadow
directory), and admin-plane operations (account provisioning, password
resets, membership, machine identities, agent registration, organizations)
run on S2S machine tokens obtained through the standard OAuth
`client_credentials` flow (`POST /oidc/token`).

The transport is a self-contained HTTP client — no vendor SDK dependency.

## Module

| module | contents |
|---|---|
| `code.zhenbei.tech/unilibs/iam-uiam` | single module, single package `uiam` (`/uiam`); requires `code.zhenbei.tech/unilibs/iam` |

## Relationship with unilibs-go/iam

- [`unilibs-go/iam`](https://github.com/zhenbeitech) (module
  `code.zhenbei.tech/unilibs/iam`) is the framework: it defines the `iam/api`
  contracts and ships the local engine. It has zero awareness of this
  repository (no import, not part of its gate).
- This repo is an optional extension. Business projects either depend on this
  adapter or implement `api.Service` themselves — the interface discipline is
  unchanged, and this source tree doubles as the reference blueprint.
- Dependency direction: this repo → `unilibs-go/iam`, never the reverse.

## Capabilities

- `api.Service`: login pass-through with MFA / tenant-selection pending gates
  (structured `api.PendingError`, hosts extract intermediate credentials via
  `errors.As`), JWKS RS256 verification (`GET /oauth2/jwks.json`, kid cache
  with rotation window), tenant-boundary enforcement on the `tenant_code`
  claim, shadow identity directory (missing rows are created on demand and
  never block login), permission codes from the `permissions` claim or the
  permission endpoint with a fail-closed 5-minute cache, registration with
  best-effort account push (self-healing re-push on retry).
- `api.EIAMService` + `api.OrgService`: membership provisioning/status,
  machine identity (M2M application) lifecycle, agent (AIC) registration and
  status transitions, organization tree management, machine login
  (`client_credentials`, machine/agent principal mapping on Verify). The
  capabilities that need local shadow stores are enabled via
  `WithShadowStores`; without them the affected methods return
  `api.ErrNotImplemented` (501) — no silent degradation.
- `api.AuditService` / `api.PiiRevealService`: always 501 — audit and PII
  reveal authority stays with the remote platform; hosts needing local
  records can assemble the local GORM sinks directly.

## Minimal wiring

```go
import (
    iamapi "code.zhenbei.tech/unilibs/iam/api"
    "code.zhenbei.tech/unilibs/iam-uiam/uiam"
)

// dir: shadow identity backend (api.IdentityStore; typically
// localiam.NewGormIdentityStore(db) from unilibs-go/iam's local engine)
svc, err := uiam.NewService(uiam.Config{
    BaseURL:    "https://iam.example.com",
    TenantCode: "my-system", // required: tenant isolation boundary for Verify
    ClientID:   "...", ClientSecret: "...", // S2S admin plane; absent → 501 on those methods
}, dir)
// svc implements iamapi.Service (plus the EIAM/Org extension faces)
var _ iamapi.Service = svc
```

Configuration fields carry `yaml` tags under the `uiam.*` keys (`base_url`,
`tenant_code`, `client_id`, `client_secret`, `jwks_app_id`, `jwks_url`,
`permissions_cache_ttl`, `timeout`, `insecure_skip_tenant_check`) so hosts
can embed `uiam.Config` directly in their own config structures.

## Contract tests

The package ships the TCK execution site for the `iam/contract` suite plus a
full httptest stub suite that runs on every build. Real-server rows are
gated by environment variables (`UIAM_BASE_URL`, `UIAM_TENANT_CODE`,
`UIAM_S2S_CLIENT_ID`, `UIAM_S2S_CLIENT_SECRET`; scenario material via
`UIAM_TCK_*`) and explicitly skip when unset — never fake green.

## Build

- Requires Go 1.27+.
- Gate: `node scripts/gate.ts` — GOWORK=off build + full tests (zero TS
  dependencies; node ≥ 22.18 executes `.ts` natively).
- Equivalent direct commands: `GOWORK=off go build ./... && GOWORK=off go test ./...`.

## Versioning

Independent tags starting at `v0.1.0` (the module lives at the repo root, so
tags carry no prefix). Tags are milestone anchors and are never moved.

## License

[Apache-2.0](LICENSE)
