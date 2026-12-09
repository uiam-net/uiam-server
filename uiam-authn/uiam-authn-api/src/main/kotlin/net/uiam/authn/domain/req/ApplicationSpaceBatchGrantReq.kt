package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotEmpty

/**
 * 批量授权应用访问空间请求
 *
 * @author UIAM Team
 */
@Schema(description = "批量授权应用访问空间请求")
data class ApplicationSpaceBatchGrantReq(

    @field:Schema(description = "应用ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "应用ID不能为空")
    val applicationId: String,

    @field:Schema(description = "空间ID列表", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotEmpty(message = "空间ID列表不能为空")
    val spaceIds: List<String>,

    @field:Schema(description = "权限列表", example = "[\"read\", \"write\"]", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val permissions: List<String>? = null,

    @field:Schema(description = "创建人ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val createdBy: Long? = null
)
