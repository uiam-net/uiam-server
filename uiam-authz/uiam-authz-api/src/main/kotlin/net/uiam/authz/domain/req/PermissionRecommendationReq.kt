package net.uiam.authz.domain.req

/**
 * 权限集推荐请求（perm-recommend P9）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class PermissionRecommendationReq(
    /** 业务需求描述，例如「运营同学需要查看和导出审计数据」 */
    val requirement: String
)
