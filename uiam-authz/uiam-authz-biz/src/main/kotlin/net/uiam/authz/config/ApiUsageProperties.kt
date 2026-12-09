package net.uiam.authz.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * API 使用埋点配置（api-usage-tracking S2）。
 *
 * 观察型采集成员×端点使用事实（模板化路径、节流采样），为僵尸权限分析/
 * 角色挖掘/访问审查积累数据地基。挂在 uiam.security.* 下与
 * login-anomaly/privilege-anomaly/risk-profiling 同系列（安全数据工程开关）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.api-usage")
data class ApiUsageProperties(
    /** 总开关：false 时切面直接短路，零开销 */
    var enabled: Boolean = true,
    /** 每 (成员,方法,路径) 采样窗口秒数——休眠分析以 90 天为窗，默认 1 小时粒度足够 */
    var throttleSeconds: Long = 3600,
    /** 采集路径前缀白名单，白名单外不采集 */
    var pathPrefixes: List<String> = listOf("/admv1", "/sysv1", "/v1", "/mcp")
)
