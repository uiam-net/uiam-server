package net.uiam.authn.domain.req

import java.io.Serializable
import jakarta.validation.constraints.NotBlank

/**
 * 刷新 Token 请求
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class RefreshTokenReq(
    /**
     * 刷新令牌
     */
    @field:NotBlank(message = "刷新令牌不能为空")
    val refreshToken: String
) : Serializable {

    companion object {
        private const val serialVersionUID = 1L
    }
}
