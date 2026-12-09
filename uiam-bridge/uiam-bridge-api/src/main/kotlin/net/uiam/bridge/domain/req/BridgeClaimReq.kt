package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.core.domain.enums.bridge.BridgeEntityType

/**
 * 实体接管请求（POST /admv1/identity-sources/{uuid}/claim）
 *
 * 仅 `hybrid` 阶段允许：把指定实体（或全部绑定）从源端托管切换为 UIAM 本地可写
 * （`managed_by_source = false`）。`claim_all` 与 `uuids` 二选一。
 *
 * @author UIAM Team
 */
data class BridgeClaimReq(

    /** 实体类型（claim_all 时可空；按 uuids 接管时必填） */
    @field:JsonProperty("entity_type")
    val entityType: BridgeEntityType? = null,

    /** 待接管实体的 uuid 列表（role_assignment 语义为绑定 uuid） */
    @field:JsonProperty("uuids")
    val uuids: List<String>? = null,

    /** 接管该源下全部绑定（entity_type 为空 = 全实体类型） */
    @field:JsonProperty("claim_all")
    val claimAll: Boolean = false,
)
