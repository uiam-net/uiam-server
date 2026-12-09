package net.uiam.core.config

import jakarta.annotation.PostConstruct
import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * 嵌入式单租户 headless 模式配置（opt-in，默认关闭 = 完整多租户形态，行为零变化）。
 *
 * `uiam.embedded.enabled=true` 时，部署由本配置引导：启动期播种内置租户/管理员/
 * 预置 broker 客户端（由消费方任务落地），多租户面收敛为单租户。配置缺陷必须
 * fail-fast：绑定完成后（[PostConstruct] 在 ConfigurationProperties 绑定之后回调）
 * 校验失败即拒绝启动。
 *
 * @property enabled 是否启用嵌入式单租户模式
 * @property tenantCode 内置租户 code（保留码 "system" 不可用）
 * @property tenantName 内置租户显示名
 * @property adminUsername 内置管理员用户名
 * @property adminPassword 内置管理员初始密码（8..100 位）
 * @property brokerClientId 预置 OAuth2 broker 客户端 id（小写字母/数字/连字符）
 * @property brokerClientSecret broker 客户端密钥（>= 32 位）
 * @property allowedAudiences 预置客户端接受的 audience 清单
 * @property webhookUrl SaaS 侧 webhook 回调地址（可选；配置后必须配 webhook-secret）
 * @property webhookSecret webhook 签名密钥（>= 16 位）
 */
@ConfigurationProperties(prefix = "uiam.embedded")
data class EmbeddedModeProperties(
    val enabled: Boolean = false,
    val tenantCode: String = "default",
    val tenantName: String = "Default Workspace",
    val adminUsername: String = "admin",
    val adminPassword: String = "",
    val brokerClientId: String = "",
    val brokerClientSecret: String = "",
    val allowedAudiences: List<String> = listOf("uiam-embedded"),
    val webhookUrl: String? = null,
    val webhookSecret: String? = null
) {
    /** 预置登录客户端 id：`{tenantCode}-login-client`（trim + 小写规范化） */
    fun loginClientId(): String = "${tenantCode.trim().lowercase()}-login-client"

    /** 容器在属性绑定完成后回调，fail-fast 校验配置完整性 */
    @PostConstruct
    fun init() {
        validateOrThrow()
    }

    /**
     * enabled=false 时直接放行（缺省空白密钥是合法的关闭态）；
     * enabled=true 时任一缺陷抛 [IllegalStateException] 拒绝启动（fail-closed）。
     */
    fun validateOrThrow() {
        if (!enabled) {
            return
        }
        check(tenantCode != RESERVED_TENANT_CODE) {
            "uiam.embedded.tenant-code '$tenantCode' is reserved and cannot be used in embedded mode"
        }
        check(TENANT_CODE_PATTERN.matches(tenantCode)) {
            "uiam.embedded.tenant-code '$tenantCode' must match ${TENANT_CODE_PATTERN.pattern}"
        }
        check(ADMIN_USERNAME_PATTERN.matches(adminUsername)) {
            "uiam.embedded.admin-username '$adminUsername' must match ${ADMIN_USERNAME_PATTERN.pattern}"
        }
        check(adminPassword.length in 8..100) {
            "uiam.embedded.admin-password length must be 8..100 (got ${adminPassword.length})"
        }
        check(BROKER_CLIENT_ID_PATTERN.matches(brokerClientId)) {
            "uiam.embedded.broker-client-id '$brokerClientId' must match ${BROKER_CLIENT_ID_PATTERN.pattern}"
        }
        check(brokerClientSecret.length >= 32) {
            "uiam.embedded.broker-client-secret must be at least 32 characters (got ${brokerClientSecret.length})"
        }
        if (!webhookUrl.isNullOrBlank()) {
            check(!webhookSecret.isNullOrBlank() && webhookSecret.length >= 16) {
                "uiam.embedded.webhook-secret must be non-blank and at least 16 characters when webhook-url is set"
            }
        }
    }

    companion object {
        /** 多租户面保留的内置系统租户码，嵌入式模式不得占用 */
        const val RESERVED_TENANT_CODE = "system"

        private val TENANT_CODE_PATTERN = Regex("^[a-z0-9][a-z0-9_-]{1,48}[a-z0-9]$")
        private val ADMIN_USERNAME_PATTERN = Regex("^[a-zA-Z0-9_-]{3,50}$")
        private val BROKER_CLIENT_ID_PATTERN = Regex("^[a-z0-9-]+$")
    }
}
