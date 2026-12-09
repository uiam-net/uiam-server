package net.uiam.authn.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.resp.LoginOptionsResp
import net.uiam.connector.core.registry.ConnectorRegistry
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.authn.service.OidcClientDirectory

/**
 * 第一方门户登录方式协商端点（U1 user-app completion Task 3，branch (b)）
 *
 * `GET /v1/auth/login-options`：门户登录页渲染登录方式所需的一次性协商。
 * - client_id 缺失 / 未知：连接器与 passkey 按关渲染（账密登录永远可用），
 *   `self_signup_enabled` / `qr_enabled` 仍返回真实开关值。
 *
 * 解析链（全部只读消费既有服务，零新存储读）：
 * 1. client_id → `authn_applications` 行（[OidcClientDirectory]，同一软删/停用基线）；
 * 2. application.tenantId + defaultSpaceCode → [SpaceRepository.findSpaceByCode] → 空间；
 * 3. 空间内部 id → [ConnectorConfigService.listEnabled] → 连接器清单，
 *    mode 取 [ConnectorRegistry] provider 登录模式（小写枚举名，与 auth-url 同口径）；
 * 4. `passkey_enabled` 取空间列；`self_signup_enabled` 取 sys_config
 *    `login.allow_self_signup`（匿名请求 scope 解析为系统级 (0,0)，命中种子默认值）。
 *
 * 公开性：`/v1/auth/` 前缀通配在 SecurityConfig 已 permitAll（AuthController 登录面同链），
 * 登录页无 JWT 可携带，本端点无需新增放行规则。
 *
 * @author UIAM Team
 * @since 2026-09-09
 */
@Tag(name = "🔐 认证授权", description = "用户认证、登出、Token 撤销等接口")
@RestController
@RequestMapping("/v1/auth")
class LoginOptionsController(
    private val clientDirectory: OidcClientDirectory,
    private val tenantService: ITenantBaseService,
    private val spaceRepository: SpaceRepository,
    private val connectorConfigService: ConnectorConfigService,
    private val connectorRegistry: ConnectorRegistry,
    private val systemConfigService: ISystemConfigService,
) {

    /**
     * 登录方式协商（第一方门户）。
     *
     * **已废弃**：登录方式清单改由认证流程编排的 METHOD_CHOOSER stage
     * `payload.method_options` 随步骤下发（社交类附 launch 启动信息），不再是
     * 会话外独立协商调用；迁移指引见 `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；端点行为保持不变，
     * 至少保留 2 个大版本后再评估下线。
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排（METHOD_CHOOSER stage payload）；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    @GetMapping("/login-options")
    @Operation(
        summary = "登录方式协商",
        description = "门户登录页渲染所需登录方式：连接器清单 / passkey / 扫码 / 自注册开关（可选 client_id 走应用空间解析）"
    )
    fun loginOptions(@RequestParam("client_id", required = false) clientId: String?): LoginOptionsResp {
        val selfSignupEnabled = systemConfigService.getBoolean(SELF_SIGNUP_CONFIG_KEY, DEFAULT_SELF_SIGNUP)

        val app = clientId?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { clientDirectory.findByClientId(it) }
            ?: return LoginOptionsResp(
                appName = defaultAppName(),
                qrEnabled = true,
                selfSignupEnabled = selfSignupEnabled,
            )

        val appName = app.name?.takeIf { it.isNotBlank() }
            ?: app.clientId?.takeIf { it.isNotBlank() }
            ?: defaultAppName()

        val space = app.tenantId
            ?.takeIf { !app.defaultSpaceCode.isNullOrBlank() }
            ?.let { tenantInternalId ->
                runCatching { spaceRepository.findSpaceByCode(tenantInternalId, app.defaultSpaceCode!!) }.getOrNull()
            }

        val connectors = space?.id
            ?.let { spaceInternalId ->
                runCatching { connectorConfigService.listEnabled(spaceInternalId) }.getOrDefault(emptyList())
            }
            .orEmpty()
            .mapNotNull { entity ->
                val type = entity.connectorType?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                val mode =
                    connectorRegistry.getProvider(type)?.getLoginMode()?.name?.lowercase() ?: DEFAULT_MODE
                LoginOptionsResp.ConnectorOption(type = type, mode = mode)
            }

        return LoginOptionsResp(
            appName = appName,
            // 默认空间 uuid：社交登录入口（/v1/connectors/*?space_id=）登录前无上下文，
            // 必须由本端点下发；空间未解析（client 缺失/未知/default_space_code 空/查库失败）时为 null
            spaceId = space?.uuid,
            connectors = connectors,
            passkeyEnabled = space?.passkeyEnabled == true,
            // qrEnabled 恒 true（与托管页 task-7 brief 同口径：扫码确认登录全量开放）
            qrEnabled = true,
            selfSignupEnabled = selfSignupEnabled,
        )
    }

    /** 应用名兜底：系统 branding.app_name 配置优先（未配置返回 "uiam"） */
    private fun defaultAppName(): String =
        systemConfigService.getValue(BRANDING_APP_NAME_CONFIG_KEY, DEFAULT_APP_NAME) ?: DEFAULT_APP_NAME

    companion object {
        private const val DEFAULT_APP_NAME = "uiam"
        private const val DEFAULT_MODE = "redirect"
        private const val DEFAULT_SELF_SIGNUP = false

        /** sys_config 键：自助注册开关（种子 data/07-init-system-configs.yaml） */
        private const val SELF_SIGNUP_CONFIG_KEY = "login.allow_self_signup"

        /** sys_config 键：门户品牌名（可选配置，无种子默认——未配置走 "uiam" 兜底） */
        private const val BRANDING_APP_NAME_CONFIG_KEY = "branding.app_name"
    }
}
