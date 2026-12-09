package net.uiam.core.domain.resp

/**
 * 用户空间列表响应对象
 */
data class UserSpacesResp(
    val currentSpace: SpaceResp?,
    val spaces: List<SpaceResp>
)
