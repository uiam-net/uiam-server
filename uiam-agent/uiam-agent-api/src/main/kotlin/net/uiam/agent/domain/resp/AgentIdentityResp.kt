package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 智能体身份码（AIC）登记响应 DTO
 *
 * 对外暴露的登记信息（id 为 uuid 字符串；`aic` 为外部自然键字符串，
 * 不受 UUID-only 契约限制，同 `clientId` 例外条款）。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
data class AgentIdentityResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    /** 智能体身份码（外部自然键） */
    val aic: String? = null,

    /** AIC 类型：ONTOLOGY / ENTITY */
    val aicType: String? = null,

    /** AIC 状态：PENDING / REGISTERED / REJECTED / SUSPENDED / REVOKED */
    val aicStatus: String? = null,

    /** 本体 AIC（实体登记时指向其本体） */
    val ontologyAic: String? = null,

    /** 签发方 ARSP 标识 */
    val aicIssuer: String? = null,

    /** 应用 uuid（Agent Principal 的 OAuth2 载体） */
    val applicationId: String? = null,

    @field:JsonIgnore
    val internalApplicationId: Long? = null,

    /** CAI 证书序列号 */
    val caiSerial: String? = null,

    /** CAI 证书到期时间 */
    val caiNotAfter: OffsetDateTime? = null,

    /** 登记来源：MANUAL / REGISTRY */
    val source: String? = null,

    /** 注册完成时间 */
    val registeredAt: OffsetDateTime? = null,

    /** 注销时间 */
    val revokedAt: OffsetDateTime? = null,

    val createdAt: OffsetDateTime? = null,

    val updatedAt: OffsetDateTime? = null
)
