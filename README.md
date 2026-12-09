# UIAM — Unified Identity and Access Management

Apache-2.0 · Spring Boot 4.2 · Spring Security 7 · Kotlin · Java 21+ · MySQL & PostgreSQL

> An Okta-style unified identity and access management platform — authentication,
> authorization, multi-tenancy and compliance-ready auditing in a single deployable service.

UIAM (Universal Identity and Access Management) is a modern IAM server built on
**Spring Boot 4 / Kotlin / Spring Security 7** with a built-in OAuth 2.1 Authorization
Server. It provides multi-tenant, multi-space identity infrastructure for both
employee-facing (EIAM) and consumer-facing (CIAM) scenarios.

[中文文档](README.zh-CN.md)

## ✨ Core Features

- **Unified authentication entry** — in-house apps (username/password) and third-party
  apps (OAuth 2.1) managed in one place, with one token issuer for both.
- **Multi-tenant + multi-space** — SaaS-grade isolation via `tenant_id` / `space_id`
  enforced at the repository layer, not by convention.
- **EIAM / CIAM dual mode** — employee identity with org structure, or simplified
  consumer identity; selectable per tenant.
- **OAuth 2.1 Authorization Server** — authorization code (+PKCE), client credentials,
  token exchange (RFC 8693), dynamic client registration (RFC 7591), resource
  indicators (RFC 8707), RP-initiated logout, and an MCP/resource-server friendly
  protected-resource registry (RFC 9728).
- **RBAC** — function permissions + data permissions, role hierarchies, separation of
  duties (SSD/DSD), permission gating with deny-by-default on write endpoints.
- **MFA** — TOTP, SMS/email verification codes, WebAuthn/FIDO2 (passkeys), QR login.
- **Social login** — Google, GitHub, WeChat / WeCom / Wework-style connectors with a
  pluggable connector SPI.
- **Modern protocol surface** — OIDC discovery, JWT signing with key rotation,
  machine-to-machine (service account) tokens, personal API keys, token introspection.
- **Auditing & ops** — structured audit events, operation logs, Prometheus alerts,
  job center with reconciler, E2E scenario suite.

## 🏗 Tech Stack

| Layer | Technology |
|---|---|
| Framework | Spring Boot 4.2, Spring Security 7 (Authorization Server built-in) |
| Language | Kotlin (JVM target 21, built with JDK 25) |
| Persistence | jOOQ (code-generated from Liquibase changelog), dual-dialect MySQL 8 + PostgreSQL 16+ |
| Migrations | Liquibase (fresh-install and upgrade paths both supported) |
| Cache/Session | Redis 7 |
| Build | Gradle 9 (Kotlin DSL), version-catalog + BOM managed |
| Testing | JUnit 5, H2-backed unit suite, real-database integration tests, E2E scenario suite |

## 🚀 Quick Start

### Prerequisites

- JDK 21+ (JDK 25 recommended, the build toolchain)
- Docker (for PostgreSQL/MySQL + Redis)

### 1. Start the dependencies

```bash
# PostgreSQL flavor (default)
docker compose -f scripts/docker/docker-compose.yml up -d
```

### 2. Configure the environment

Secrets are injected via environment variables; nothing sensitive is stored in the
repository. For local development you can use a `.env` file (already gitignored):

```bash
cat > .env <<'EOF'
PG_URL=jdbc:postgresql://127.0.0.1:5432/uiam_test?currentSchema=public&stringtype=unspecified
PG_USERNAME=postgres
PG_PASSWORD=localdev
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_PASSWORD=localdev
EOF
```

### 3. Run

```bash
./gradlew :uiam-server:bootRun --args='--spring.profiles.active=dev,pg'
```

For MySQL instead: use `scripts/docker/docker-compose.mysql.yml` and
`--spring.profiles.active=dev,mysql`.

### 4. Verify

- Health: `http://localhost:8081/actuator/health`
- OIDC discovery: `http://localhost:8081/.well-known/openid-configuration`
- API docs: `http://localhost:8081/swagger-ui.html`

### Run the test suite

```bash
./gradlew test                     # full unit suite (H2-backed)
./gradlew :uiam-server:test --tests 'net.uiam.server.e2e.E2eSuite'  # E2E (needs Docker)
```

## 📦 Module Map

```
uiam-server-ce/
├── uiam-core/          # identity, tenant, space, membership (api + biz)
├── uiam-authn/         # login flows, sessions, MFA, social login, API keys (api + biz)
├── uiam-authz/         # RBAC, permission engine, policy decision (api + biz)
├── uiam-audit/         # audit events + query API
├── uiam-metadata/      # taxonomy engine + extensible attributes
├── uiam-dept/          # department / org structure
├── uiam-agent/         # AI-agent identity, delegation, programmatic authorization
├── uiam-protocol/      # OIDC/OAuth2 protocol surface (core, header, oidc)
├── uiam-connector/     # social login connectors (github, google, wecom, weapp, ...)
├── uiam-gateway/       # gateway integration (incl. Higress adapter)
├── uiam-job/           # job center (definitions, triggers, execution logs)
├── uiam-bridge/        # sidecar bridge for legacy ERP integration
├── uiam-jooq/          # jOOQ code generation (reads Liquibase changelog)
└── uiam-server/        # boot module: wiring, config, E2E suite
```

## 📚 Documentation

- **Interactive API docs** — Springdoc OpenAPI: `http://localhost:8081/swagger-ui.html`
  after startup (list endpoint conventions and RSQL `filter` syntax are documented
  in every `@Operation` annotation).
- **Liquibase changelog guide** — schema conventions and the fresh-install workflow:
  [`uiam-server/src/main/resources/db/changelog/README.md`](uiam-server/src/main/resources/db/changelog/README.md)
- **Module READMEs** — each module documents its own responsibility and extension points.

A full documentation site is planned alongside the first release.

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). By participating, you agree to abide by the
[Code of Conduct](CODE_OF_CONDUCT.md). Commits are DCO sign-off
(`git commit -s`).

## 🔐 Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).
Do not open public issues for security reports.

## 📄 License

[Apache License 2.0](LICENSE) — © 2026 Zhenbei (真北科技). Third-party attributions in
[NOTICE](NOTICE).
