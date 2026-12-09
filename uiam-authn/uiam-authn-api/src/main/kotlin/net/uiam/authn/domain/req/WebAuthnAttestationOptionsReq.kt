package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema

/**
 * Passkey 注册选项请求
 *
 * @author UIAM Team
 */
@Schema(description = "Passkey 注册选项请求")
data class WebAuthnAttestationOptionsReq(

    @field:Schema(description = "显示名称", example = "My Passkey", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val displayName: String? = null
)
