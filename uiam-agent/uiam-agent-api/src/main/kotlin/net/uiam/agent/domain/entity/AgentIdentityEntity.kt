package net.uiam.agent.domain.entity

import java.time.OffsetDateTime

/**
 * 智能体身份码（AIC）登记实体
 *
 * 映射 identity_agent_identities 表（GB/Z 185.2），记录 Agent Principal
 * 申领/登记的智能体身份码及其状态、签发方（ARSP）与 CAI 证书引用。
 *
 * 字段说明：
 * - [aic]: 10 级 OID 串，大写规范化存储，全局唯一（DB 约束 uk_agent_identities_aic）；
 * - [aicType]: ONTOLOGY（本体，L9=0）/ ENTITY（实体，L9≠0）；
 * - [aicStatus]: 生命周期状态，见 STATUS_* 常量；
 * - [source]: MANUAL（手工登记，M1）/ REGISTRY（API 对接 ARSP，M2）。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
data class AgentIdentityEntity(
    var id: Long? = null,

    /** 公开 ID（UUIDv7） */
    var uuid: String? = null,

    var tenantId: Long? = null,

    /** 所属 Space 内部 ID（0 仅兼容历史测试数据，新实例化强制写入真实 space_id） */
    var spaceId: Long? = 0L,

    /** 应用 ID（FK → authn_applications.id；STANDALONE_CLIENT 必填，PLATFORM_HOSTED 可空） */
    var applicationId: Long? = null,

    /** 托管模式：STANDALONE_CLIENT / PLATFORM_HOSTED */
    var hostingMode: String? = HOSTING_STANDALONE_CLIENT,

    /** 托管该数字员工的平台 M2M 应用 ID（仅 PLATFORM_HOSTED 非空） */
    var brokerApplicationId: Long? = null,

    /** 数字员工底层 identity_memberships.id（member_type=AGENT） */
    var membershipId: Long? = null,

    /** 智能体身份码（外部自然键，全局唯一） */
    var aic: String? = null,

    /** AIC 类型：ONTOLOGY / ENTITY */
    var aicType: String? = TYPE_ENTITY,

    /** AIC 状态：PENDING / REGISTERED / REJECTED / SUSPENDED / REVOKED */
    var aicStatus: String? = STATUS_REGISTERED,

    /** 实体 AIC 指向的本体 AIC（本体自身为空） */
    var ontologyAic: String? = null,

    /** 签发方 ARSP 标识（建议为 AIC 的 L6 段值） */
    var aicIssuer: String? = null,

    /** 注册完成时间 */
    var aicRegisteredAt: OffsetDateTime? = null,

    /** 注销时间 */
    var aicRevokedAt: OffsetDateTime? = null,

    /** CAI 证书序列号（引用，不存私钥） */
    var caiSerial: String? = null,

    /** CAI 证书到期时间 */
    var caiNotAfter: OffsetDateTime? = null,

    /** 登记来源：MANUAL / REGISTRY */
    var source: String? = SOURCE_MANUAL,

    /** 展示名（数字员工名） */
    var displayName: String? = null,

    /** 用途说明 */
    var description: String? = null,

    /** 实例化来源模板（FK → agent_templates.id；可空） */
    var templateId: Long? = null,

    /** 责任团队组织锚点（FK → org_organizations.id） */
    var ownerTeamId: Long? = null,

    /** 责任管理人（FK → identity_identities.id，C.1.2 定案） */
    var ownerUserId: Long? = null,

    /** 生命周期状态：ACTIVE / SUSPENDED / RETIRED / ORPHANED，见 LIFECYCLE_* 常量 */
    var lifecycleStatus: String? = LIFECYCLE_ACTIVE,

    /** 是否允许委托（默认 false，模板带入） */
    var allowDelegation: Boolean? = null,

    /** 委托深度上限（实例级覆盖，默认取模板） */
    var maxDelegationDepth: Int? = null,

    /** 上次权限 review 时间 */
    var lastReviewedAt: OffsetDateTime? = null,

    /** 外部 Agent 系统标识（如外部编排平台） */
    var externalAgentSystem: String? = null,

    /** 外部系统内该 agent 的主键 */
    var externalAgentId: String? = null,

    /** 租户内业务编码（外部 agentName 解析键） */
    var agentCode: String? = null,

    /** 自主度分级：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS */
    var autonomyLevel: String? = "L1_SUPERVISED",

    /** JSON：实例级只严不宽行为边界覆盖 */
    var boundaryOverride: String? = null,

    /** 实例级最大 Access Token TTL 覆盖（秒，只能比模板更短） */
    var maxTokenTtlOverride: Int? = null,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null,

    /** 删除时间（软删除，null = 未删除） */
    var deletedAt: OffsetDateTime? = null
) {
    /** 是否处于已注册（可用）状态 */
    fun isRegistered(): Boolean = aicStatus == STATUS_REGISTERED && deletedAt == null

    /** 是否已注销 */
    fun isRevoked(): Boolean = aicStatus == STATUS_REVOKED

    companion object {
        const val TYPE_ONTOLOGY = "ONTOLOGY"
        const val TYPE_ENTITY = "ENTITY"

        const val STATUS_PENDING = "PENDING"
        const val STATUS_REGISTERED = "REGISTERED"
        const val STATUS_REJECTED = "REJECTED"
        const val STATUS_SUSPENDED = "SUSPENDED"
        const val STATUS_REVOKED = "REVOKED"

        const val SOURCE_MANUAL = "MANUAL"
        const val SOURCE_REGISTRY = "REGISTRY"

        const val LIFECYCLE_ACTIVE = "ACTIVE"
        const val LIFECYCLE_SUSPENDED = "SUSPENDED"
        const val LIFECYCLE_RETIRED = "RETIRED"
        const val LIFECYCLE_ORPHANED = "ORPHANED"

        const val HOSTING_STANDALONE_CLIENT = "STANDALONE_CLIENT"
        const val HOSTING_PLATFORM_HOSTED = "PLATFORM_HOSTED"
    }
}
