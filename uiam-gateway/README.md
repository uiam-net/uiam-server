# uiam-gateway：网关适配器域（社区贡献契约）

> 建立时间：2026-09-05 · 面向：新增网关适配器的开发者与社区贡献者
>
> 本目录把"UIAM 期望状态 → 某网关可执行配置"的转换代码化：统一 SPI（`uiam-gateway-api`）+ 每个网关一个具体适配器模块，逐个实现，未来可由社区贡献。

## 1. 模块布局与边界

```
uiam-gateway/
├── uiam-gateway-api        # SPI：GatewayAdapter 接口 + 输入/输出模型 + UIAM 注入头契约常量
│                           #   纯 Kotlin 契约模块——零 UIAM 内部依赖、零 Spring 强依赖，贡献者只需看它
├── uiam-gateway-biz        # 适配器注册表（Spring 自动收集）+ /admv1/gateway-adapters 管理端点
└── uiam-gateway-higress    # Higress 适配器实现（只依赖 api，可独立测试）——首个参考实现
```

**核心属性：新增网关零核心改动。**

- 新增一个网关 = 新增一个 Gradle 模块 + 一个实现 `GatewayAdapter` 的 `@Component`，不改任何既有代码（见 §2）。
- 注册表用 Spring 自动收集 `List<GatewayAdapter>`，按 `id` 建索引；重复 id 启动即失败（fail-fast）。
- 管理端点沿用既有 `/admv1/**` 租户管理员门禁，`SecurityConfig` 零改动：
  - `GET /admv1/gateway-adapters` —— 适配器元数据（id / displayName / version / capabilities）；
  - `POST /admv1/gateway-adapters/{id}/generate-config` —— 生成配置产物（documents 命名分段 + notes 告示）；未知 id 返回 404。
- **边界（v1 裁定）**：只做**配置产物生成**——纯函数、无持久化、无外呼，生成即返回，不落库（路由拓扑归网关管，UIAM 只是决策源）。向网关管理面的推送与事件订阅属能力位预留（见 §3 能力位表，GW-2）。

## 2. 四步新增一个适配器（零核心改动）

以未来 APISIX 适配器（`id = "apisix"`）为例；v1 可对照首个参考实现
[HigressGatewayAdapter.kt](uiam-gateway-higress/src/main/kotlin/net/uiam/gateway/higress/HigressGatewayAdapter.kt)：

1. **新 Gradle 模块**：建 `uiam-gateway/uiam-gateway-apisix/`，依赖 `uiam-gateway-api`（Spring 仅 compileOnly 即可）——build 脚本镜像 [uiam-gateway-higress/build.gradle.kts](uiam-gateway-higress/build.gradle.kts)。
2. **实现 `GatewayAdapter` 并标 `@Component`**：接口与实现约定见 [GatewayAdapter.kt](uiam-gateway-api/src/main/kotlin/net/uiam/gateway/api/GatewayAdapter.kt)；`id` 取全局唯一的小写短名（注册键 + API 路径段），`capabilities()` 如实声明能力位（§3）。
3. **settings.gradle.kts include**（在 [../settings.gradle.kts](../settings.gradle.kts) 的 `uiam-gateway` 段加一行）：

   ```kotlin
   include("uiam-gateway:uiam-gateway-apisix")
   ```

4. **boot 加依赖**（在 [../uiam-server/build.gradle.kts](../uiam-server/build.gradle.kts) 加一行，注册表即自动收集该适配器）：

   ```kotlin
   implementation(project(":uiam-gateway:uiam-gateway-apisix"))
   ```

除第 3/4 步的两行 include/依赖外，**不改任何既有文件**——加完后 `GET /admv1/gateway-adapters` 即可见新适配器，`POST /admv1/gateway-adapters/apisix/generate-config` 即可用。

## 3. SPI 演进纪律：只增不改

- `uiam-gateway-api` 的既有接口方法与模型**不得改签名**——社区适配器按本契约编译，破坏性变更 = 破坏所有下游。
- 新能力一律走**新能力位或新接口**（例如未来的推送面规划为独立接口），既有适配器零感知；`POLICY_PUSH`、`EVENT_SUBSCRIPTION` 由后续独立接口扩展（GW-2）。

能力位表（`GatewayCapability`）：

| 能力位 | 状态 | 说明 |
|---|---|---|
| `ROUTE_PLUGIN_CONFIG` | ✅ v1 已实现 | 路由级插件配置生成（边缘认证 + 外部授权），Higress 适配器支持 |
| `MCP_HOSTING_CONFIG` | 预留 | MCP 托管 / marketplace 配置生成 |
| `POLICY_PUSH` | 预留（GW-2） | 推送策略到网关管理面（先 GW-0 实测 API 形态） |
| `EVENT_SUBSCRIPTION` | 预留（GW-2） | 吊销 / CAEP 事件订阅通道 |

## 4. 生成器约定（generateConfig）

- **纯函数**：无 IO、无外呼、不落库；输入即 `GatewayConfigInput`（网关无关的期望状态），输出即 `GatewayConfigResult`（命名分段文档 + notes）。
- **确定性**：同输入两次生成逐字节一致——不依赖随机/哈希序，Map 构造用插入序（LinkedHashMap）。
- **fail-closed 硬编码**：安全底线由生成器写死、输入不可覆盖（如 ext-auth `failure_mode_allow: false`）。
- **notes 告示惯例**：凡"未经实测""字段名待核对""二选一"的字段，生成器必须在 `notes` 里主动声明（参考 Higress 适配器的固定 + 条件 notes），运营者逐条核对后再启用。
- **测试**：生成逻辑每个分支都有单测；YAML 输出以测试断言为契约。

## 5. YAML 输出与 Yaml.Plain

v1 适配器不引第三方 YAML 库，使用模块内微型确定性 emitter（约定：String 一律双引号并转义，2 空格缩进，同输入逐字节一致）。Higress 模块的 [YamlEmitter.kt](uiam-gateway-higress/src/main/kotlin/net/uiam/gateway/higress/YamlEmitter.kt) 是参考实现（`internal`，各适配器模块自带、可照抄模式）：

- 普通字符串 → 双引号 + 转义；
- 网关插件 schema 的**固定枚举值**（如 ext-auth 的 `endpoint_mode: forward_auth`、`request_method: POST`）→ 用 `Yaml.Plain("forward_auth")` 原样输出、不加引号。

`Yaml.Plain` 的适用范围与限制（仅限固定安全枚举值，不得携带引号/换行等特殊字符）见该文件 KDoc。
