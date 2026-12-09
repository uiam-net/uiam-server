# UIAM — 统一身份认证与授权管理平台

Apache-2.0 · Spring Boot 4.2 · Spring Security 7 · Kotlin · Java 21+ · MySQL & PostgreSQL

> 类 Okta 的统一身份认证与授权管理系统——认证、授权、多租户隔离与合规审计，单服务交付。

UIAM（Universal Identity and Access Management）是基于 **Spring Boot 4 / Kotlin /
Spring Security 7** 构建的现代化 IAM 服务器，内置 OAuth 2.1 授权服务器，为员工侧
（EIAM）与用户侧（CIAM）场景提供多租户、多空间的身份基础设施。

[English](README.md)

## ✨ 核心特性

- **统一认证入口**：自家应用（用户名密码）与第三方应用（OAuth 2.1）统一管理，
  统一令牌签发。
- **多租户 + 多空间**：通过 `tenant_id` / `space_id` 实现企业级 SaaS 隔离，
  由仓储层基线谓词强制执行，而非依赖约定。
- **EIAM / CIAM 双模式**：员工身份（含组织架构）或简化的用户身份，按租户可选。
- **OAuth 2.1 授权服务器**：授权码（+PKCE）、客户端凭证、令牌交换（RFC 8693）、
  动态客户端注册（RFC 7591）、资源指示符（RFC 8707）、RP 发起登出，以及面向
  MCP / 资源服务器的受保护资源登记（RFC 9728）。
- **RBAC 权限模型**：功能权限 + 数据权限，角色继承链、职责分离（SSD/DSD）、
  写端点默认拒绝的权限门禁。
- **MFA**：TOTP、短信/邮箱验证码、WebAuthn/FIDO2（Passkey）、扫码登录。
- **社交登录**：Google、GitHub、微信生态连接器，可插拔 Connector SPI。
- **现代协议面**：OIDC 发现、JWT 签名与密钥轮换、M2M 服务账号令牌、
  个人 API Key、令牌内省。
- **审计与运维**：结构化审计事件、操作日志、Prometheus 告警规则、
  任务中心（含对账器）、E2E 场景套件。

## 🏗 技术栈

| 层 | 技术 |
|---|---|
| 框架 | Spring Boot 4.2、Spring Security 7（内置授权服务器） |
| 语言 | Kotlin（JVM 目标 21，JDK 25 构建） |
| 持久层 | jOOQ（从 Liquibase changelog 代码生成），双方言 MySQL 8 + PostgreSQL 16+ |
| 数据迁移 | Liquibase（全新安装与增量升级双路径均支持） |
| 缓存/会话 | Redis 7 |
| 构建 | Gradle 9（Kotlin DSL），version catalog + BOM 管理依赖 |
| 测试 | JUnit 5，H2 单测套件，真实数据库集成测试，E2E 场景套件 |

## 🚀 快速开始

### 前置要求

- JDK 21+（推荐 JDK 25，即构建工具链）
- Docker（用于 PostgreSQL/MySQL + Redis）

### 1. 启动依赖

```bash
# PostgreSQL 版（默认）
docker compose -f scripts/docker/docker-compose.yml up -d
```

### 2. 配置环境变量

敏感信息一律通过环境变量注入，仓库中不存放任何凭证。本地开发可用 `.env`
文件（已在 .gitignore 中）：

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

### 3. 启动

```bash
./gradlew :uiam-server:bootRun --args='--spring.profiles.active=dev,pg'
```

MySQL 版：使用 `scripts/docker/docker-compose.mysql.yml` 与
`--spring.profiles.active=dev,mysql`。

### 4. 验证

- 健康检查：`http://localhost:8081/actuator/health`
- OIDC 发现：`http://localhost:8081/.well-known/openid-configuration`
- API 文档：`http://localhost:8081/swagger-ui.html`

### 运行测试

```bash
./gradlew test                     # 全量单测（H2）
./gradlew :uiam-server:test --tests 'net.uiam.server.e2e.E2eSuite'  # E2E（需 Docker）
```

## 📦 模块地图

```
uiam-server-ce/
├── uiam-core/          # 身份、租户、空间、成员关系（api + biz）
├── uiam-authn/         # 登录流程、会话、MFA、社交登录、API Key（api + biz）
├── uiam-authz/         # RBAC、权限引擎、策略决策（api + biz）
├── uiam-audit/         # 审计事件 + 查询 API
├── uiam-metadata/      # 树引擎 + 扩展属性
├── uiam-dept/          # 部门 / 组织架构
├── uiam-agent/         # AI Agent 身份、委托、程序化授权
├── uiam-protocol/      # OIDC/OAuth2 协议面（core、header、oidc）
├── uiam-connector/     # 社交登录连接器（github、google、wecom、weapp 等）
├── uiam-gateway/       # 网关集成（含 Higress 适配器）
├── uiam-job/           # 任务中心（定义、触发器、执行日志）
├── uiam-bridge/        # 遗留 ERP sidecar 桥接
├── uiam-jooq/          # jOOQ 代码生成（读取 Liquibase changelog）
└── uiam-server/        # Boot 模块：装配、配置、E2E 套件
```

## 📚 文档

- **交互式 API 文档**：启动后访问 `http://localhost:8081/swagger-ui.html`
  （springdoc OpenAPI；列表端点约定与 RSQL `filter` 语法见各接口的
  `@Operation` 注解说明）。
- **Liquibase 变更集指南**（表约定与全新安装流程）：
  [`uiam-server/src/main/resources/db/changelog/README.md`](uiam-server/src/main/resources/db/changelog/README.md)
- **模块 README**：各模块的职责与扩展点在其目录内 README 中说明。

完整文档站将随首个正式版本一起发布。

## 🤝 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。参与即表示同意遵守
[行为准则](CODE_OF_CONDUCT.md)。提交需 DCO 签名（`git commit -s`）。

## 🔐 安全

漏洞请私下上报——见 [SECURITY.md](SECURITY.md)。请勿为安全问题开公开 Issue。

## 📄 许可证

[Apache License 2.0](LICENSE) — © 2026 真北科技（Zhenbei）。第三方组件归属见
[NOTICE](NOTICE)。
