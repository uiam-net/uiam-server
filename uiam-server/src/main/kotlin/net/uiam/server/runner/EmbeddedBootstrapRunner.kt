package net.uiam.server.runner

import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.stereotype.Component
import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.server.service.EmbeddedBootstrapService

/**
 * 嵌入式单租户启动自举入口（spec 2026-12-07 §4.1-5）。
 *
 * 仅 `uiam.embedded.enabled=true` 时装配（默认关闭 = 完整多租户形态，行为零变化）。
 * `HIGHEST_PRECEDENCE + 10` 使自举先于 `EiamStaffAttributeSeedRunner`（无显式 @Order，
 * 默认最低优先级）执行，确保 eiam 员工属性种子跑在本自举刚建好的 default/eiam 空间之后。
 *
 * 失败即中止启动：配置缺陷（validateOrThrow fail-fast）与播种异常都向上抛，
 * 由 Spring Boot 以应用启动失败呈现，绝不带病运行。
 */
@Component
@ConditionalOnProperty(prefix = "uiam.embedded", name = ["enabled"], havingValue = "true")
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
class EmbeddedBootstrapRunner(
    private val props: EmbeddedModeProperties,
    private val embeddedBootstrapService: EmbeddedBootstrapService
) : ApplicationRunner {

    override fun run(args: ApplicationArguments) {
        props.validateOrThrow()
        embeddedBootstrapService.bootstrap(props)
    }
}
