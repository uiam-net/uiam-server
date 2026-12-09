package net.uiam.server.config.tenant

import org.jooq.Configuration as JooqConfiguration
import org.slf4j.LoggerFactory
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.jooq.autoconfigure.DefaultConfigurationCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import net.uiam.server.config.tenant.TenantFilterMode.DETECT_LOG
import net.uiam.server.config.tenant.TenantFilterMode.DISABLED

/**
 * 多租户隔离 jOOQ 过滤器装配（P0 方案 S2）。
 *
 * 把 [TenantScopeVisitListener] 通过 [DefaultConfigurationCustomizer] 注册到 jOOQ。
 * 该 customizer 与 unilibs 的 `uniJooqListenerCustomizer` 并存——Spring Boot
 * 会按顺序调用所有 `DefaultConfigurationCustomizer` Bean，互不覆盖。
 *
 * ## 配置
 *
 * ```yaml
 * uiam:
 *   tenant:
 *     filter:
 *       mode: DETECT_LOG   # DETECT_LOG | DETECT_THROW | DISABLED
 *       enabled: true      # 等价于 mode=DISABLED，用于快速关闭
 * ```
 *
 * 默认 [TenantFilterMode.DETECT_LOG]：仅记日志，不阻断。这是 S2 阶段的安全默认值。
 * S5 阶段全部 repository 修复后切到 `DETECT_THROW`，进入 fail-closed。
 *
 * ## 为何不放在 unilibs
 *
 * VisitListener 本身是 jOOQ 通用机制，但租户表注册表 [TenantScopedTables]
 * 是 uiam-server 专属数据契约（50+ 张表按业务语义分类）。放在 uiam-server 内，
 * 避免 republish unilibs，也让注册表随业务 schema 演进一起维护。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Configuration
@EnableConfigurationProperties(TenantFilterProperties::class)
class JooqTenantIsolationConfig {

    companion object {
        private val log = LoggerFactory.getLogger(JooqTenantIsolationConfig::class.java)
    }

    /**
     * 把 [TenantScopeVisitListener] 接到 jOOQ Configuration。
     *
     * `cfg.set(VisitListener...)` 是 varargs 重载；Kotlin 单值会包装为单元素数组。
     * 这里用 `set(VisitListenerProvider)` 而非直接 `set(VisitListener)`——
     * jOOQ 每次执行查询时通过 provider 取新实例，避免 listener 内部状态（QueryScopeStack）
     * 跨查询泄漏。
     */
    @Bean
    @ConditionalOnProperty(
        prefix = "uiam.tenant.filter",
        name = ["enabled"],
        havingValue = "true",
        matchIfMissing = true
    )
    fun uiamTenantFilterCustomizer(props: TenantFilterProperties): DefaultConfigurationCustomizer {
        val mode = props.resolvedMode()
        log.info(
            "多租户隔离 jOOQ VisitListener 已装配，模式: {}（{}）",
            mode,
            when (mode) {
                DETECT_LOG -> "仅记日志，不阻断；S3 修复全部调用点后切 DETECT_THROW"
                TenantFilterMode.DETECT_THROW -> "fail-closed：违规查询立即抛异常"
                DISABLED -> "已关闭，不做校验"
            }
        )
        return DefaultConfigurationCustomizer { cfg: JooqConfiguration ->
            // 每次查询取新实例：listener 持有 per-query 状态（QueryScopeStack），
            // 不能跨查询复用同一个对象。
            cfg.set(org.jooq.VisitListenerProvider { TenantScopeVisitListener(mode) })
        }
    }
}

/**
 * 多租户过滤配置项。
 *
 * ```yaml
 * uiam:
 *   tenant:
 *     filter:
 *       mode: DETECT_LOG
 *       enabled: true
 * ```
 *
 * `enabled=false` 是 [DISABLED] 的快捷开关。两者同时设置时，`enabled=false` 优先。
 *
 * @author UIAM Team
 */
@ConfigurationProperties(prefix = "uiam.tenant.filter")
data class TenantFilterProperties(
    /** 是否启用过滤器。false 等价于 mode=DISABLED。默认 true。 */
    val enabled: Boolean = true,
    /** 校验模式，默认 DETECT_LOG。 */
    val mode: TenantFilterMode = DETECT_LOG
) {
    /**
     * 解析最终生效的模式：`enabled=false` 时强制 DISABLED。
     */
    fun resolvedMode(): TenantFilterMode =
        if (!enabled) DISABLED else mode
}
