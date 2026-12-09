package net.uiam.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * 数据库配置属性
 *
 * @property tablePrefix 表前缀（默认为 uiam_）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Component
@ConfigurationProperties(prefix = "uiam.database")
data class DatabaseProperties(
    /**
     * 数据库表前缀（已废弃，保留仅为向后兼容）
     *
     * 当前实现不使用全局前缀，表名直接使用业务模块前缀：
     * - tenant_* (租户管理)
     * - user_* (用户管理)
     * - authz_* (授权管理)
     * - authn_* (认证管理)
     * - identity_* (身份集成)
     * - security_* (安全模块)
     * - audit_* (审计日志)
     *
     * @deprecated 不再使用全局表前缀，此字段保留仅为配置兼容性
     */
    var tablePrefix: String = ""
)
