package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotEmpty

/**
 * 更新应用空间权限请求
 *
 * @author UIAM Team
 */
@Schema(description = "更新应用空间权限请求")
data class ApplicationSpacePermissionsUpdateReq(

    @field:Schema(description = "应用ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "应用ID不能为空")
    val applicationId: String,

    @field:Schema(description = "空间ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "空间ID不能为空")
    val spaceId: String,

    @field:Schema(description = "权限列表", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotEmpty(message = "权限列表不能为空")
    val permissions: List<String>
)
