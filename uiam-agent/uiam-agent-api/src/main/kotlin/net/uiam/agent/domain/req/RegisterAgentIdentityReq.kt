package net.uiam.agent.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import java.time.OffsetDateTime

/**
 * 登记智能体身份码（AIC）请求
 *
 * M1 手工登记模式：管理员录入在外部 ARSP（注册服务方）申领到的 AIC。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
data class RegisterAgentIdentityReq(
    /**
     * 智能体身份码（10 级 OID 串，大小写不敏感，存储时统一大写）
     */
    @field:NotBlank(message = "智能体身份码不能为空")
    @field:Size(max = 64, message = "智能体身份码长度不能超过64个字符")
    val aic: String,

    /**
     * 应用 uuid（Agent Principal 的 OAuth2 载体，authn_applications.uuid）
     */
    @field:NotBlank(message = "应用 uuid 不能为空")
    val applicationId: String,

    /**
     * 签发方 ARSP 标识（缺省时服务端取 AIC 的 L6 段值）
     */
    @field:Size(max = 64, message = "签发方标识长度不能超过64个字符")
    val aicIssuer: String? = null,

    /**
     * 本体 AIC（仅实体 AIC 可填；须与 aic 同 L1~L8 码段且 L9=0）
     */
    @field:Size(max = 64, message = "本体 AIC 长度不能超过64个字符")
    val ontologyAic: String? = null,

    /**
     * CAI 智能体身份证书序列号（可选，引用不存私钥）
     */
    @field:Size(max = 128, message = "证书序列号长度不能超过128个字符")
    val caiSerial: String? = null,

    /**
     * CAI 证书到期时间（ISO-8601，可选）
     */
    val caiNotAfter: OffsetDateTime? = null
)
