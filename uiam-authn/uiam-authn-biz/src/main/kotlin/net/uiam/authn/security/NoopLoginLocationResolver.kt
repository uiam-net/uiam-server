package net.uiam.authn.security

import org.springframework.stereotype.Component

/**
 * 登录位置解析默认实现（login-anomaly P11）
 *
 * 恒返 null：项目当前不内置 GeoIP 数据源（数据源/合规选型是独立产品决策）。
 * 检测层据此退化为「新 IP 首次登录」告警。接入离线 IP 库（ip2region /
 * GeoLite2 等）时，实现 [LoginLocationResolver] 并注册 bean 即可升级为
 * 位置级异地检测。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class NoopLoginLocationResolver : LoginLocationResolver {

    override fun resolveLocation(ip: String?): String? = null
}
