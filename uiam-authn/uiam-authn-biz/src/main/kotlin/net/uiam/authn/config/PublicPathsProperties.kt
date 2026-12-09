package net.uiam.authn.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * 公开端点清单扩展配置（integration-scenarios 015）
 *
 * 代码基线（SecurityConfig 硬编码 permitAll：登录/OIDC/health/docs 等）之外，
 * 允许部署侧通过 `uiam.security.public-paths.additional-paths` 增补匿名放行路径——
 * 场景诉求是"公开端点在一处可配置、可审计"，而不是散落在各处代码里。
 *
 * 语义约束：
 * - **只增不减**：基线清单是安全默认（含 anyRequest().denyAll() 兜底），
 *   本配置无法收紧基线，只能显式追加（新增公开路径有 PR/配置评审痕迹）；
 * - 路径为 Ant/PathPattern 风格（如 /v1/portal/ 加通配段）；
 * - 规则位置：插在代码基线 permitAll 之后、/v1 兜底 authenticated 规则之前——
 *   更具体的规则必须在前，追加路径不会被 authenticated/denyAll 覆盖。
 *
 * @author UIAM Team
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.public-paths")
data class PublicPathsProperties(
    /** 部署级追加的匿名放行路径（Ant 风格，如 /v1/portal/ 加通配段） */
    var additionalPaths: List<String> = emptyList()
) {

    /** 空白项剔除后返回（容错 yml 手误），不改变只增语义 */
    fun effectivePaths(): List<String> = additionalPaths.map { it.trim() }.filter { it.isNotBlank() }
}
