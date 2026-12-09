package net.uiam.authz.engine.abac

import java.time.OffsetDateTime
import org.springframework.stereotype.Component
import net.uiam.authz.domain.model.AuthorizationRequest

/**
 * 环境属性贡献者：`env.now`（服务器当前时间，OffsetDateTime）
 *
 * 条件示例：`env.now.hour >= 9 && env.now.hour < 18`（工作时间窗）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class EnvironmentAttributeContributor : AttributeContributor {

    override fun namespace(): String = AbacConditionEvaluator.NAMESPACE_ENV

    override fun contribute(request: AuthorizationRequest): Map<String, Any?> = mapOf(
        "now" to OffsetDateTime.now(),
    )
}
