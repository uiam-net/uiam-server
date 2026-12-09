package net.uiam.agent.domain.req

import jakarta.validation.constraints.Size
import java.time.OffsetDateTime

/**
 * 更新智能体身份码（AIC）登记信息请求
 *
 * 仅允许更新登记元数据；`aic` 与应用绑定关系不可变，
 * 生命周期状态走 suspend / resume / revoke 专用端点。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
data class UpdateAgentIdentityReq(
    /**
     * 签发方 ARSP 标识
     */
    @field:Size(max = 64, message = "签发方标识长度不能超过64个字符")
    val aicIssuer: String? = null,

    /**
     * 本体 AIC（仅实体 AIC 可填；须与 aic 同 L1~L8 码段且 L9=0）
     */
    @field:Size(max = 64, message = "本体 AIC 长度不能超过64个字符")
    val ontologyAic: String? = null,

    /**
     * CAI 证书序列号
     */
    @field:Size(max = 128, message = "证书序列号长度不能超过128个字符")
    val caiSerial: String? = null,

    /**
     * CAI 证书到期时间（ISO-8601）
     */
    val caiNotAfter: OffsetDateTime? = null
)
