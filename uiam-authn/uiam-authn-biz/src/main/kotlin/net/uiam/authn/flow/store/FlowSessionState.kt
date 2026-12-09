package net.uiam.authn.flow.store

/**
 * flow 会话中的租户候选（识别出多个成员身份时的 TENANT_SELECTION 阶段选项，spec §6.2）
 *
 * @property code 租户编码
 * @property name 租户名称
 * @property membershipInternalId 对应成员关系内部 id（选中后回填 [FlowSessionState.identifiedMembershipInternalId]）
 */
data class TenantCandidate(val code: String, val name: String, val membershipInternalId: Long)

/**
 * 认证 flow 会话状态（spec §六）
 *
 * 一次 flow 执行的全部可变上下文，由 [FlowSessionStore] 序列化到 Redis / 内存。
 * `val` 字段是会话创建时固化的执行环境（flow 身份 + 客户端指纹），`var` 字段随 stage 推进演进。
 * 签名是 Task 9/10/14（引擎/服务/接线）的依赖，勿随意改动。
 *
 * @property flowToken 会话令牌（外部携带的 flow token，Redis key 的尾段）
 * @property flowInternalId flow 内部雪花 id（服务端解析 uuid 后所得，仅内部流转）
 * @property flowSlug flow 编码（如 default-authentication）
 * @property designation flow 用途分类（[net.uiam.authn.flow.domain.enums.FlowDesignationEnum] name）
 * @property tenantInternalId 发起时解析出的租户内部 id（可空：CIAM 场景先识别后选租户）
 * @property tenantCode 发起时解析出的租户编码
 * @property tenantName 发起时解析出的租户名称
 * @property spaceInternalId 发起时解析出的空间内部 id
 * @property appClientId 客户端应用 clientId（自然键）
 * @property appUuid 客户端应用 uuid
 * @property clientIp 客户端 IP（会话固化指纹，防 token 换手）
 * @property userAgent 客户端 UA（会话固化指纹）
 * @property currentBindingUuid 当前 stage binding uuid；null = 流程已到终态
 * @property passedEvidence 已通过的证据集合（[net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum].name）
 * @property identifiedMembershipInternalId 已识别的成员关系内部 id（IDENTIFICATION 阶段产出）
 * @property identifiedUserInternalId 已识别的用户内部 id（IDENTIFICATION 阶段产出）
 * @property tenantCandidates 多租户候选（TENANT_SELECTION 阶段展示，选中后清空）
 * @property stageRetries 各 stage binding 的失败重试计数（超 [FlowEngineProperties.maxStageRetries] 终止 flow）
 * @property hardExpiresAt 会话总寿命硬上限（超期即作废，滑动 TTL 不可续）
 * @property spaceUuid 发起时解析出的空间 UUID（StagePayload.space_id 输出源）
 * @property lockedTenantInternalId 租户锁定内部 id（显式 tenant_code 或非跨租户 client 锁定）
 */
data class FlowSessionState(
    val flowToken: String,
    val flowInternalId: Long,
    val flowSlug: String,
    val designation: String,
    val tenantInternalId: Long?, val tenantCode: String?, val tenantName: String?,
    val spaceInternalId: Long?,
    val appClientId: String?, val appUuid: String?,
    val clientIp: String, val userAgent: String,
    var currentBindingUuid: String?,               // null = 流程已到终态
    val passedEvidence: MutableSet<String> = mutableSetOf(),   // AuthnEvidenceEnum.name
    var identifiedMembershipInternalId: Long? = null,
    var identifiedUserInternalId: Long? = null,
    var tenantCandidates: List<TenantCandidate> = emptyList(),
    val stageRetries: MutableMap<String, Int> = mutableMapOf(),
    val hardExpiresAt: java.time.Instant,          // 总寿命硬上限
    val spaceUuid: String? = null,
    val lockedTenantInternalId: Long? = null,
)
