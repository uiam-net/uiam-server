package net.uiam.authn.domain.dto

/**
 * API Key 实时状态快照（UTIS v1 Task 9，PDP 实时吊销门禁专用）。
 *
 * 供 `uiam-agent-biz` 的 ProgrammaticDecisionService 经 `IPersonalApiKeyService`
 * 在进程内查询，不出网（非 HTTP Resp 契约）——全部字段 uuid/String，无雪花 Long。
 *
 * 语义对齐 [ApiKeyIntrospectResp]：
 * - `active=false` 时不携带治理信息（roleScope 为 null、effectiveRoleIds 为空）；
 * - 查无此 key 由 `IPersonalApiKeyService.getApiKeyLiveStatus` 返回 null 表达，与本类无关。
 */
data class ApiKeyLiveStatus(

    /** 是否有效（key 在册、未撤销、未过期，且创建者/主体/租户均处于有效状态） */
    val active: Boolean,

    /** 角色范围：full=全部角色, custom=指定角色（inactive 时为 null） */
    val roleScope: String? = null,

    /**
     * 生效角色 uuid 列表：full 模式为所属 membership 的有效角色全集，
     * custom 模式为 metadata 中的自定义集合（inactive 时为空）。
     */
    val effectiveRoleIds: List<String> = emptyList()
)
