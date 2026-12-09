package net.uiam.authn.domain.resp

/**
 * Token 撤销结果
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
data class TokenRevocationResp(
    /**
     * 是否成功
     */
    val success: Boolean,

    /**
     * 结果消息
     */
    val message: String,

    /**
     * 用户 ID（可选）
     */
    val userId: String? = null,

    /**
     * Token JTI（可选）
     */
    val tokenJti: String? = null
)
