package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import java.io.Serializable

/**
 * 实体接管响应（POST /admv1/identity-sources/{uuid}/claim）
 *
 * @author UIAM Team
 */
data class BridgeClaimResp(

    /** 实体类型（claim_all 未指定实体类型时为 null） */
    @field:JsonProperty("entity_type")
    val entityType: BridgeEntityType? = null,

    /** 本次切换为 UIAM 托管（managed_by_source = false）的绑定条数 */
    @field:JsonProperty("claimed")
    val claimed: Int,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
