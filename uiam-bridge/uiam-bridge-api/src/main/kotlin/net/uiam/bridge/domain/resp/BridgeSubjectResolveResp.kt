package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 主体解析响应（POST /v1/bridge/sources/{uuid}/resolve-subject）
 *
 * 把 membership uuid 换算成 ERP 侧标识与组织外部 id 集合，供 Agent PDP 做
 * 「外部 id 视角」的授权判定；结果可按 [cacheTtlSeconds] 短缓存。
 *
 * @author UIAM Team
 */
data class BridgeSubjectResolveResp(

    /** 成员关系 uuid（回显） */
    @field:JsonProperty("membership_uuid")
    val membershipUuid: String,

    /** 成员用户名 */
    @field:JsonProperty("username")
    val username: String,

    /** ERP 侧外部用户 id（未同步绑定时为 null） */
    @field:JsonProperty("external_user_id")
    val externalUserId: String? = null,

    /** 主体类型：human（自然人成员）/ system（SERVICE_ACCOUNT/AGENT 机器主体） */
    @field:JsonProperty("account_type")
    val accountType: String,

    /** 主组织的 ERP 外部 id（无主组织为 null） */
    @field:JsonProperty("primary_org_external_id")
    val primaryOrgExternalId: String? = null,

    /** 全部所属组织的 ERP 外部 id 集合 */
    @field:JsonProperty("org_external_ids")
    val orgExternalIds: List<String> = emptyList(),

    /** 成员状态：active / disabled */
    @field:JsonProperty("member_status")
    val memberStatus: String,

    /** 结果建议缓存时长（秒） */
    @field:JsonProperty("cache_ttl_seconds")
    val cacheTtlSeconds: Int = 60,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
