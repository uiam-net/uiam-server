package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import java.time.OffsetDateTime
import jakarta.validation.constraints.NotBlank

/**
 * 授权应用访问空间请求
 *
 * @author UIAM Team
 */
@Schema(description = "授权应用访问空间请求")
data class ApplicationSpaceGrantReq(

    @field:Schema(description = "应用ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "应用ID不能为空")
    val applicationId: String,

    @field:Schema(description = "空间ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "空间ID不能为空")
    val spaceId: String,

    @field:Schema(description = "权限列表", example = "[\"read\", \"write\"]", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val permissions: List<String>? = null,

    @field:Schema(description = "创建人ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val createdBy: Long? = null,

    @field:Schema(description = "过期时间", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val expiresAt: OffsetDateTime? = null
)
