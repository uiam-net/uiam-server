# Contributing to UIAM

Thanks for your interest in contributing to UIAM! This document describes how to
set up, develop, and submit changes.

## Development setup

- **JDK**: 21+ required (JDK 25 recommended — it is the build toolchain; artifacts
  target Java 21 via `--release 21`).
- **Docker**: needed for PostgreSQL/MySQL/Redis in local runs and the E2E suite.
- **IDE**: any; IntelliJ IDEA with the Kotlin plugin is the common choice.

```bash
git clone https://github.com/uiam-net/uiam-server-ce.git
cd uiam-server-ce
docker compose -f scripts/docker/docker-compose.yml up -d   # or docker-compose.mysql.yml
cat > .env <<'EOF'
PG_URL=jdbc:postgresql://127.0.0.1:5432/uiam_test?currentSchema=public&stringtype=unspecified
PG_USERNAME=postgres
PG_PASSWORD=localdev
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_PASSWORD=localdev
EOF
./gradlew build          # full build + test suite
```

Read the module READMEs, the Liquibase changelog guide
([uiam-server/src/main/resources/db/changelog/README.md](uiam-server/src/main/resources/db/changelog/README.md))
and the conventions notes in each module's KDoc before your first change.

## Ground rules

1. **MySQL and PostgreSQL must both work.** Any persistence-related change (Liquibase,
   jOOQ queries, handwritten SQL) must stay dual-dialect compatible. Prefer portable
   Liquibase change types; when dialects differ, add explicit branches for both.
2. **UUID-only external contracts.** HTTP contracts (responses, paths, query/body
   params) never expose snowflake `Long` ids — uuid strings only. The guard test
   `UuidOnlyRespContractTest` enforces this; if it goes red, fix the contract class,
   never the test.
3. **Multi-tenant isolation is non-negotiable.** `tenant_id` / `space_id` filtering,
   interceptors and data-permission logic must not be bypassed.
4. **Wire fixtures are the anti-drift guard.** Changes to consumer-facing Resp/Result
   classes require regenerating fixtures and updating SDK mirrors in the same change.
   Never hand-edit files under `src/test/resources/contract/wire/`.
5. **Business failures go through `throwError(ErrorCodeEnum, ...)`** — it returns
   `Nothing` and composes with Elvis/guard clauses; problems surface as RFC 9457
   problem+json via the single library exception advice. Do not invent parallel
   error-handling schemes.

## Branching and commits

- Branch from `main`, name it `type/topic` — `feat/…`, `fix/…`, `docs/…`, `refactor/…`.
- Commit message format: `type(scope): subject`
  (e.g. `feat(auth): add WebAuthn registration confirmation`).
- Each pull request should be one coherent change, with tests.

## Tests

- Every behavior change ships with tests. Run the full suite before pushing:
  `./gradlew test`
- Changes to SQL or migrations should be exercised against both databases locally
  when feasible (compose files for both are in `scripts/docker/`).
- The E2E scenario suite (`net.uiam.server.e2e.E2eSuite`) requires Docker.

## DCO / License

- This project is Apache-2.0. Contributions are accepted under the same license
  (inbound = outbound, per Apache-2.0 §5).
- Commits must be signed off (Developer Certificate of Origin):

```bash
git commit -s -m "feat(auth): your change"
```

This certifies that you wrote (or have the right to submit) the change — see the
[DCO text](https://developercertificate.org/).

## Review process

- A maintainer reviews every PR; CI must be green (build + tests + trace guard).
- Keep PRs focused; split unrelated work into separate PRs.
- For protocol/contract-level changes, open an issue first to discuss the design.
