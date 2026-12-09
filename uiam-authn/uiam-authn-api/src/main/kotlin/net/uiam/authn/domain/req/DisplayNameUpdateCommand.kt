package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 显示名称更新命令
 *
 * @author UIAM Team
 */
@Schema(description = "显示名称更新命令")
data class DisplayNameUpdateCommand(

    @field:Schema(description = "显示名称", requiredMode = Schema.RequiredMode.REQUIRED)
    val displayName: String
)
