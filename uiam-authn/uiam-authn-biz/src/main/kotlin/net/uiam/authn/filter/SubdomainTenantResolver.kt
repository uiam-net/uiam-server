package net.uiam.authn.filter

import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component

/**
 * 子域名租户解析器
 *
 * 从 HTTP Host header 解析租户代码：
 * - tenant-a.console.uiam.net -> "tenant-a"
 * - tenant-a.uiam.net -> "tenant-a"
 * - console.uiam.net -> null (系统租户)
 * - uiam.net -> null (无租户)
 *
 * 支持查询参数 ?tenant_id=xxx 作为本地开发 fallback
 */
@Component
class SubdomainTenantResolver(
    @Value("\${uiam.tenant.resolver.base-domain:uiam.net}")
    private val baseDomain: String,

    @Value("\${uiam.tenant.resolver.console-suffix:.console}")
    private val consoleSuffix: String = ".console",

    @Value("\${uiam.tenant.resolver.query-param-enabled:true}")
    private val queryParamEnabled: Boolean = true
) {
    companion object {
        const val PARAM_TENANT_ID = "tenant_id"
    }

    /**
     * 从 Host header 解析租户代码
     *
     * 解析规则：
     * - console.uiam.net -> null (系统租户，特殊处理)
     * - uiam.net -> null (无租户，跳转到发现页)
     * - tenant-a.console.uiam.net -> "tenant-a"
     * - tenant-a.uiam.net -> "tenant-a"
     * - localhost -> null (不支持子域名)
     */
    fun resolveFromHost(host: String): String? {
        // localhost 不解析
        if (host == "localhost" || host.startsWith("localhost:")) return null

        // 移除端口号
        val hostname = host.substringBefore(":")

        // console.uiam.net -> 系统租户 -> 返回 null
        if (hostname == "console.$baseDomain") return null

        // uiam.net -> 无租户 -> 返回 null
        if (hostname == baseDomain) return null

        // tenant-a.console.uiam.net -> tenant-a
        val consoleSuffixEscaped = Regex.escape(consoleSuffix)
        val consolePattern = Regex("([a-zA-Z0-9_-]+)${consoleSuffixEscaped}\\.${Regex.escape(baseDomain)}")
        consolePattern.find(hostname)?.groupValues?.get(1)?.let { return it }

        // tenant-a.uiam.net -> tenant-a
        val authPattern = Regex("([a-zA-Z0-9_-]+)\\.${Regex.escape(baseDomain)}")
        authPattern.find(hostname)?.groupValues?.get(1)?.let { return it }

        return null
    }

    /**
     * 从查询参数解析租户 ID（开发调试用）
     */
    fun resolveFromQueryParam(paramValue: String?): Long? {
        if (!queryParamEnabled || paramValue.isNullOrBlank()) return null
        return paramValue.toLongOrNull()
    }

    /**
     * 判断 Host 是否为系统租户
     */
    fun isSystemConsole(host: String): Boolean {
        val hostname = host.substringBefore(":")
        return hostname == "console.$baseDomain"
    }

    /** 空间解析结果 */
    data class SpaceResolution(
        val tenantCode: String,
        val spaceCode: String? = null
    )

    /**
     * 从 Host header 解析租户+空间
     *
     * 解析规则：
     * - console.uiam.net → system 租户，无空间（返回 null）
     * - uiam.net → 无租户（返回 null）
     * - tenant-a.console.uiam.net → 租户 "tenant-a"，无空间（默认空间）
     * - tenant-a-eiam.console.uiam.net → 租户 "tenant-a"，空间 "eiam"
     * - tenant-a-eiam-prod.console.uiam.net → 租户 "tenant-a"，空间 "eiam-prod"
     *
     * 约束：租户 code 中禁止使用 `-`（使用 `_` 替代），因此用首个 `-` 分割 tenantCode 和 spaceCode。
     */
    fun resolveSpaceFromHost(host: String): SpaceResolution? {
        // localhost 不解析
        if (host == "localhost" || host.startsWith("localhost:")) return null

        // 移除端口号
        val hostname = host.substringBefore(":")

        // console.uiam.net → 系统租户 → 返回 null
        if (hostname == "console.$baseDomain") return null

        // uiam.net → 无租户 → 返回 null
        if (hostname == baseDomain) return null

        // 提取 console 子域名前缀：tenant-a-eiam.console.uiam.net → tenant-a-eiam
        val consoleSuffixEscaped = Regex.escape(consoleSuffix)
        val consolePattern = Regex("(.+)${consoleSuffixEscaped}\\.${Regex.escape(baseDomain)}")
        val prefix = consolePattern.find(hostname)?.groupValues?.get(1) ?: return null

        // 空前缀不应出现（正则已要求 .+），但做防御性检查
        if (prefix.isBlank()) return null

        // 用首个 `-` 分割：之前为 tenantCode，之后全部为 spaceCode
        val dashIndex = prefix.indexOf('-')
        return if (dashIndex == -1) {
            // 无 `-` → 纯租户码，无空间
            SpaceResolution(tenantCode = prefix, spaceCode = null)
        } else {
            val tenantCode = prefix.substring(0, dashIndex)
            val spaceCode = prefix.substring(dashIndex + 1)
            // spaceCode 为空则视为无空间（如 "tenant-"）
            if (spaceCode.isBlank()) {
                SpaceResolution(tenantCode = tenantCode, spaceCode = null)
            } else {
                SpaceResolution(tenantCode = tenantCode, spaceCode = spaceCode)
            }
        }
    }
}
