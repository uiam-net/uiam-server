package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 设置成员领导者查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "设置成员领导者查询参数")
data class SetMemberLeaderQuery(
    @field:Schema(description = "是否设置为领导者", requiredMode = Schema.RequiredMode.REQUIRED)
    val isLeader: Boolean
)
