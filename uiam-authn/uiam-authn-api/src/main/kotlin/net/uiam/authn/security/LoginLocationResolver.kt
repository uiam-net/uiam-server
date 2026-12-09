package net.uiam.authn.security

/**
 * 登录来源位置解析器（login-anomaly P11，可插拔）
 *
 * 把登录来源 IP 解析为地理位置文本（如「浙江省杭州市」「California, US」）。
 * 返回 null 表示位置未知——检测层自动退化为「新 IP 首次登录」告警。
 *
 * 默认实现 [net.uiam.authn.security.NoopLoginLocationResolver] 恒返 null：
 * 不引入 GeoIP 数据源（数据源/合规选型是独立产品决策）。将来接入
 * ip2region / GeoLite2 等离线库时，实现本接口并注册 bean 即可无缝升级为
 * 位置级异地检测，无需改动检测与告警链路。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
interface LoginLocationResolver {

    /**
     * @param ip 登录来源 IP（可能为 null：早期流水未记录）
     * @return 位置文本；位置未知返回 null
     */
    fun resolveLocation(ip: String?): String?
}
