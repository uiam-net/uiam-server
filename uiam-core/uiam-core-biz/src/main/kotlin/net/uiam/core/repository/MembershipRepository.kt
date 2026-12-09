package net.uiam.core.repository

import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.crypto.UiamCryptoService
import net.uiam.core.domain.entity.MembershipEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SQLDialect
import org.jooq.SortField
import org.jooq.impl.DSL
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzRoles
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentityMemberships
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 租户成员关系仓储——手机号/邮箱的**加解密边界**（等保 P2，2026-10-17）。
 *
 * domain entity 全程明文；落库前经 [UiamCryptoService] 密文化（AES-256-GCM v1:）+ 算盲索引
 * （HMAC-SHA256），读出后解密。等值查询一律走 *_idx 盲索引列（E.164/trim+小写归一后 HMAC），
 * 密文列（EMAIL/PHONE）上不出现任何 WHERE 条件（随机 IV 不可等值比较）；
 * uk_membership_tenant_phone/email 唯一键绑在 idx 列上，冲突语义（409）不变。
 */
@Repository
open class MembershipRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val crypto: UiamCryptoService,
    // legacy ERP sidecar bridge：回写钩子（Task 10 落实现）；ObjectProvider + 可空以便 seam 惰性（无 bean 时零开销）
    private val writebackHook: ObjectProvider<IBridgeWritebackHook>? = null
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
    private val table = t
    private val allFields = t.fields()

    // ================================ Query Methods ================================

    open fun findMembershipById(id: Long): MembershipEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapMembership)
    }

    open fun findMembershipByUuid(uuid: String): MembershipEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    open fun findMembershipByTenantAndUsername(tenantId: Long, username: String): MembershipEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.USERNAME.eq(username))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    /** SCIM usernames are case-insensitive and soft-deleted memberships still reserve their names. */
    open fun usernameReserved(tenantId: Long, username: String, exceptId: Long? = null): Boolean =
        dsl.fetchExists(dsl.selectOne().from(table).where(
            t.TENANT_ID.eq(tenantId)
                .and(t.USERNAME.equalIgnoreCase(username))
                .and(exceptId?.let { t.ID.ne(it) } ?: DSL.noCondition()),
        ))

    open fun findMembershipByUsername(username: String): MembershipEntity? {
        // 跨租户：认证引导阶段租户尚未绑定，需按用户名跨租户查找主成员关系
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.USERNAME.eq(username))
                .and(t.DELETED_AT.isNull)
                .orderBy(t.IS_PRIMARY.desc(), t.CREATED_AT.asc())
                .limit(1)
                .fetchOne(::mapMembership)
        }
    }

    open fun listMembershipsByTenant(tenantId: Long): List<MembershipEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.CREATED_AT.asc())
            .fetch(::mapMembership)
    }

    /**
     * 租户级用户列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * MembershipRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageMembershipsByTenantFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapMembership, *allFields)
    }

    open fun listMembershipsByTenant(
        tenantId: Long,
        status: Int? = null,
        memberType: String? = null
    ): List<MembershipEntity> {
        var condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
        status?.let { condition = condition.and(t.STATUS.eq(it)) }
        memberType?.takeIf { it.isNotBlank() }?.let { condition = condition.and(t.MEMBER_TYPE.eq(it)) }

        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapMembership)
    }

    open fun listMembershipsByIdentity(identityId: Long): List<MembershipEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.IDENTITY_ID.eq(identityId).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapMembership)
    }

    /**
     * 空间成员列表（统一查询标准入口）。
     *
     * 基线谓词（space 路径参数 + 软删 + 仅活跃成员，保留端点现状语义）在仓储层强制追加，
     * [extraCondition] 是 MembershipRsqlFilterAdapter 编译产物（filter/q），二者 AND——
     * 空间边界不可被查询语言覆盖。排序经 [SortField] 白名单映射传入。
     */
    open fun pageMembershipsBySpaceFilter(
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        var condition: Condition = t.SPACE_ID.eq(spaceId)
            .and(t.DELETED_AT.isNull)
            .and(t.STATUS.eq(1))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapMembership, *allFields)
    }

    /**
     * 按外部组装的 Condition 分页查询成员（高级搜索,Task 14）。
     *
     * 调用方（UserSearchService）负责基线谓词（tenant/space/deleted_at）与
     * 条件树编译产物;排序经 [org.jooq.SortField] 白名单映射传入,不拼接 SQL 文本。
     */
    open fun pageMembershipsByCondition(
        condition: Condition,
        sortFields: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        return dsl.pageSelect(table, condition, sortFields, pageNum, pageSize, ::mapMembership, *allFields)
    }

    /**
     * 角色成员列表（统一查询标准入口，/admv1/roles/{roleId}/users）。
     *
     * 基线谓词在仓储层强制追加：membership 软删 + 租户哨兵（andTenantIdIfScoped，
     * 含 tenant_id=0 全局哨兵）AND EXISTS(authz_subject_roles：role_id=路径参数、
     * subject_type=USER、租户/空间上下文过滤、未删)——角色关联边界不可被查询语言覆盖。
     * [extraCondition] 是 MembershipRsqlFilterAdapter 编译产物（filter/q）。
     *
     * 注意：不按 membership.space_id 做等值过滤——租户级成员 space_id=0 也可能持有
     * 该角色，等值过滤会漏掉既有结果（回归）。
     *
     * @param roleId 角色内部 ID（路径参数基线，不是 filter selector）
     */
    open fun pageMembershipsByRoleFilter(
        roleId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        // subject_type 的 'USER' 字面量与 authz 模块 SubjectTypeEnum.USER 对齐
        // （core 不依赖 authz-api，无法直接引用枚举）
        val roleAssignment = DSL.exists(
            DSL.selectOne().from(sr)
                .where(sr.ROLE_ID.eq(roleId).andTenantScoped(sr))
                .and(sr.SUBJECT_TYPE.eq("USER"))
                .and(sr.SUBJECT_ID.eq(t.ID))
                .and(sr.DELETED_AT.isNull)
        )
        var condition: Condition = t.DELETED_AT.isNull.andTenantIdIfScoped(t).and(roleAssignment)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapMembership, *allFields)
    }

    /**
     * 角色关键词成员反查（identity-nl-query P17，/admv1/identity/nl-query）。
     *
     * 与 [pageMembershipsByRoleFilter] 同范式：membership 软删 + 租户哨兵在仓储层
     * 强制追加；角色匹配收进 EXISTS 子查询（code/name 模糊，角色需 status=1 且未软删），
     * 不按 membership.space_id 等值过滤（同角色成员查询语义：租户级成员也可持有角色）。
     * [roleKeyword] 须由解析层剔除 LIKE 通配符与转义符（IdentityNaturalQueryParser）。
     */
    open fun pageMembershipsByRoleKeywordFilter(
        roleKeyword: String,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        val r = AuthzRoles.AUTHZ_ROLES
        // subject_type 的 'USER' 字面量与 authz 模块 SubjectTypeEnum.USER 对齐
        // （core 不依赖 authz-api，无法直接引用枚举）
        // code/name 的 OR 必须先组合成单 Condition 再 and()：
        // 链上裸 .or() 会把租户/subject 谓词整个括进 OR 左侧，name 分支逃出租户边界
        val keywordMatch = DSL.lower(r.CODE).like("%${roleKeyword.lowercase()}%")
            .or(DSL.lower(r.NAME).like("%${roleKeyword.lowercase()}%"))
        val existsCondition = sr.SUBJECT_TYPE.eq("USER")
            .and(sr.SUBJECT_ID.eq(t.ID))
            .and(sr.DELETED_AT.isNull)
            .andTenantScoped(sr)
            .and(keywordMatch)
            .and(r.STATUS.eq(1.toShort()))
            .and(r.DELETED_AT.isNull)
        val roleAssignment = DSL.exists(
            DSL.selectOne().from(sr)
                .join(r).on(r.ID.eq(sr.ROLE_ID))
                .where(existsCondition)
        )
        var condition: Condition = t.DELETED_AT.isNull.andTenantIdIfScoped(t).and(roleAssignment)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapMembership, *allFields)
    }

    /**
     * 权限关键词成员反查（identity-nl-query P17，permission→持有者反查）。
     *
     * 链路：authz_subject_roles（租户/空间上下文过滤）→ authz_role_permissions →
     * authz_permissions（code/name 模糊，status=1 且未软删）。租户边界由
     * membership 租户哨兵 + EXISTS 内 subject_roles 租户谓词共同强制，查询语言不可覆盖。
     * [permissionKeyword] 须由解析层剔除 LIKE 通配符与转义符。
     */
    open fun pageMembershipsByPermissionKeywordFilter(
        permissionKeyword: String,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MembershipEntity> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
        val p = AuthzPermissions.AUTHZ_PERMISSIONS
        // 同上：OR 先组合成单 Condition，防止 name 分支逃出租户/subject 约束
        val keywordMatch = DSL.lower(p.CODE).like("%${permissionKeyword.lowercase()}%")
            .or(DSL.lower(p.NAME).like("%${permissionKeyword.lowercase()}%"))
        val existsCondition = sr.SUBJECT_TYPE.eq("USER")
            .and(sr.SUBJECT_ID.eq(t.ID))
            .and(sr.DELETED_AT.isNull)
            .andTenantScoped(sr)
            .and(keywordMatch)
            .and(p.STATUS.eq(1.toShort()))
            .and(p.DELETED_AT.isNull)
            .and(rp.DELETED_AT.isNull)
        val roleAssignment = DSL.exists(
            DSL.selectOne().from(sr)
                .join(rp).on(rp.ROLE_ID.eq(sr.ROLE_ID))
                .join(p).on(p.ID.eq(rp.PERMISSION_ID))
                .where(existsCondition)
        )
        var condition: Condition = t.DELETED_AT.isNull.andTenantIdIfScoped(t).and(roleAssignment)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapMembership, *allFields)
    }

    open fun countMembershipsBySpace(spaceId: Long, status: Int? = null): Int {
        var condition = t.SPACE_ID.eq(spaceId)
            .and(t.DELETED_AT.isNull)
        status?.let { condition = condition.and(t.STATUS.eq(it)) }
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(condition)
        )
    }

    open fun listActiveMembershipsByIdentity(identityId: Long): List<MembershipEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.IDENTITY_ID.eq(identityId).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .and(t.STATUS.eq(MembershipEntity.STATUS_ACTIVE))
            .fetch(::mapMembership)
    }

    /** 邮箱等值反查：走盲索引列（归一后 HMAC），密文列禁止 WHERE。归一后空白 → 不命中。 */
    open fun findMembershipByTenantAndEmail(tenantId: Long, email: String): MembershipEntity? {
        val emailIdx = crypto.emailIndex(email) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.EMAIL_IDX.eq(emailIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    /** 手机号等值反查：走盲索引列（E.164 归一后 HMAC），密文列禁止 WHERE。归一后空白 → 不命中。 */
    open fun findMembershipByTenantAndPhone(tenantId: Long, phone: String): MembershipEntity? {
        val phoneIdx = crypto.phoneIndex(phone) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.PHONE_IDX.eq(phoneIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    /**
     * 按外部标识（外部系统的主键，如业务应用 staffId）在租户内反查成员。
     *
     * 依赖 (tenant_id, external_id) 唯一约束（uk_membership_tenant_external_id）保证至多一行。
     */
    open fun findMembershipByTenantAndExternalId(tenantId: Long, externalId: String): MembershipEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.EXTERNAL_ID.eq(externalId))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    open fun findMembershipByTenantSpaceAndUsername(tenantId: Long, spaceId: Long, username: String): MembershipEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.USERNAME.eq(username))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    /** 空间内邮箱等值反查：走盲索引列。归一后空白 → 不命中。 */
    open fun findMembershipByTenantSpaceAndEmail(tenantId: Long, spaceId: Long, email: String): MembershipEntity? {
        val emailIdx = crypto.emailIndex(email) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.EMAIL_IDX.eq(emailIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    /** 空间内手机号等值反查：走盲索引列。归一后空白 → 不命中。 */
    open fun findMembershipByTenantSpaceAndPhone(tenantId: Long, spaceId: Long, phone: String): MembershipEntity? {
        val phoneIdx = crypto.phoneIndex(phone) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.PHONE_IDX.eq(phoneIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapMembership)
    }

    open fun listExpiredExternalMemberships(now: OffsetDateTime): List<MembershipEntity> {
        // 跨租户：定时任务扫描所有租户的过期外部成员，做跨租户清理
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.MEMBER_TYPE.eq(MembershipEntity.MEMBER_TYPE_EXTERNAL))
                .and(t.CONTRACT_END.lt(toLocalDateTime(now)))
                .and(t.STATUS.eq(MembershipEntity.STATUS_ACTIVE))
                .and(t.DELETED_AT.isNull)
                .fetch(::mapMembership)
        }
    }

    open fun listMembershipsBySpace(spaceId: Long, status: Int? = null): List<MembershipEntity> {
        var condition = t.SPACE_ID.eq(spaceId)
            .and(t.DELETED_AT.isNull)
        status?.let { condition = condition.and(t.STATUS.eq(it)) }

        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapMembership)
    }

    open fun findMembershipsByIds(ids: List<Long>): List<MembershipEntity> {
        if (ids.isEmpty()) return emptyList()
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.`in`(ids).andTenantIdIfScoped(t))
            .fetch(::mapMembership)
    }

    /** 跨租户按邮箱查（登录发现）：走盲索引列。归一后空白 → 空列表。 */
    open fun listMembershipsByEmail(email: String): List<MembershipEntity> {
        val emailIdx = crypto.emailIndex(email) ?: return emptyList()
        // 跨租户：登录发现阶段租户尚未绑定，需按邮箱跨租户查找成员关系
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.EMAIL_IDX.eq(emailIdx))
                .and(t.DELETED_AT.isNull)
                .fetch(::mapMembership)
        }
    }

    /** 跨租户按手机号查（登录发现）：走盲索引列。归一后空白 → 空列表。 */
    open fun listMembershipsByPhone(phone: String): List<MembershipEntity> {
        val phoneIdx = crypto.phoneIndex(phone) ?: return emptyList()
        // 跨租户：登录发现阶段租户尚未绑定，需按手机号跨租户查找成员关系
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.PHONE_IDX.eq(phoneIdx))
                .and(t.DELETED_AT.isNull)
                .fetch(::mapMembership)
        }
    }

    open fun listMembershipsByUsername(username: String): List<MembershipEntity> {
        // 跨租户：登录发现阶段租户尚未绑定，需按用户名跨租户查找成员关系
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.USERNAME.eq(username))
                .and(t.DELETED_AT.isNull)
                .fetch(::mapMembership)
        }
    }

    // ================================ Cross-table Methods (from CoreLookupStore) ================================

    open fun countActiveMembershipsByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.TENANT_ID.eq(tenantId))
                .and(t.DELETED_AT.isNull)
                .and(t.STATUS.eq(1))
        )
    }

    open fun findMembershipUuidById(id: Long): String? {
        return dsl.select(t.UUID)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(t.UUID)
    }

    /**
     * 按内部 id 跨租户单行回查（P6 Task 10：AFTER_COMMIT 事件消费者专用）。
     *
     * 事件监听线程可能不在请求上下文中（无 RequestContext 或携带其他租户），
     * [andTenantIdIfScoped] 的租户谓词在该场景不可依赖——hook 以雪花 PK 单行定位，
     * 显式 bypass（[runWithoutTenantFilter]），语义同
     * ApplicationRepository.findServiceAccountMembershipIdByClientId 的跨租户模式。
     * 仅限系统侧权威回查使用，业务请求路径禁止调用。
     */
    open fun findMembershipByIdUnscoped(id: Long): MembershipEntity? {
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.ID.eq(id))
                .and(t.DELETED_AT.isNull)
                .limit(1)
                .fetchOne(::mapMembership)
        }
    }

    // ================================ Mutation Methods ================================

    open fun insertMembership(entity: MembershipEntity): Int {
        prepareMembershipForInsert(entity)
        val inserted = dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.USERNAME, entity.username)
            .set(t.EMAIL, crypto.encrypt(crypto.normalizeEmail(entity.email)))
            .set(t.EMAIL_IDX, crypto.emailIndex(entity.email))
            .set(t.PHONE, crypto.encrypt(crypto.normalizePhone(entity.phone)))
            .set(t.PHONE_IDX, crypto.phoneIndex(entity.phone))
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.AVATAR_URL, entity.avatarUrl)
            .set(t.MEMBER_TYPE, entity.memberType)
            .set(t.STATUS, entity.status)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.APPLICATION_ID, entity.applicationId)
            .set(t.IDENTITY_ID, entity.identityId)
            .set(t.CONTRACT_START, toLocalDateTime(entity.contractStart))
            .set(t.CONTRACT_END, toLocalDateTime(entity.contractEnd))
            .set(t.POSITION_NAME, entity.positionName)
            .set(t.POSITION_CODE, entity.positionCode)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
        if (inserted > 0) {
            publishMembershipWriteback(entity)
        }
        return inserted
    }

    open fun updateMembership(entity: MembershipEntity): Int {
        val updated = dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.USERNAME, entity.username)
            .set(t.EMAIL, crypto.encrypt(crypto.normalizeEmail(entity.email)))
            .set(t.EMAIL_IDX, crypto.emailIndex(entity.email))
            .set(t.PHONE, crypto.encrypt(crypto.normalizePhone(entity.phone)))
            .set(t.PHONE_IDX, crypto.phoneIndex(entity.phone))
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.AVATAR_URL, entity.avatarUrl)
            .set(t.MEMBER_TYPE, entity.memberType)
            .set(t.STATUS, entity.status)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.APPLICATION_ID, entity.applicationId)
            .set(t.IDENTITY_ID, entity.identityId)
            .set(t.CONTRACT_START, toLocalDateTime(entity.contractStart))
            .set(t.CONTRACT_END, toLocalDateTime(entity.contractEnd))
            .set(t.POSITION_NAME, entity.positionName)
            .set(t.POSITION_CODE, entity.positionCode)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
        if (updated > 0) {
            publishMembershipWriteback(entity)
        }
        return updated
    }

    /**
     * 回写事件捕获（legacy ERP sidecar bridge）：USER 变更投递给回写钩子，由实现方
     * 入队 identity_source_writeback_outbox（Task 10）。行已软删或 status=DISABLED →
     * disable（不物理删除语义），否则 upsert。载荷为内存 map（wire 键名），只投递不落库。
     *
     * 钩子缺席（seam 惰性）或回调失败绝不影响主流程（同 publishPrivilegeChange 的 runCatching 范式）。
     */
    private fun publishMembershipWriteback(entity: MembershipEntity) {
        val tenantId = entity.tenantId ?: return
        val internalId = entity.id ?: return
        val operation =
            if (entity.deletedAt != null || entity.status == MembershipEntity.STATUS_DISABLED) {
                BridgeWritebackOperation.DISABLE
            } else {
                BridgeWritebackOperation.UPSERT
            }
        val payload: Map<String, Any?> = mapOf(
            "membership_id" to entity.uuid,
            "username" to entity.username,
            "display_name" to entity.displayName,
            "email" to entity.email,
            "phone" to entity.phone,
            "position_code" to entity.positionCode,
            "position_name" to entity.positionName,
            "status" to entity.status,
            "member_type" to entity.memberType
        )
        runCatching {
            writebackHook?.ifAvailable?.onEntityChanged(
                BridgeEntityChanged(
                    entityType = BridgeEntityType.USER,
                    operation = operation,
                    tenantId = tenantId,
                    spaceId = entity.spaceId,
                    internalId = internalId,
                    payload = payload
                )
            )
        }.onFailure {
            log.warn("membership 回写事件投递失败（不影响主流程）: internalId={}, err={}", internalId, it.message)
        }
    }

    // ================================ Extensions Primitives (扩展属性值) ================================

    companion object {
        private val log = LoggerFactory.getLogger(MembershipRepository::class.java)

        private val TOKEN_PATTERN = Regex("^f_\\d+$")

        /** 关键词成员反查等调用方的默认排序（创建时间倒序） */
        val DEFAULT_SORT: List<SortField<*>> = listOf(
            IdentityMemberships.IDENTITY_MEMBERSHIPS.CREATED_AT.desc()
        )

        /** SQL 中允许内联的仅有 ^f_\d+$ 元数据 token（字段雪花 id），任何值一律走绑定参数。 */
        private fun safeToken(token: String): String {
            check(TOKEN_PATTERN.matches(token)) { "illegal extension token: $token" }
            return token
        }
    }

    /** 浅合并（RFC 7396 语义）：PG `||`；MySQL JSON_MERGE_PATCH。未出现的键不动。partialJson 为绑定参数。 */
    open fun mergeExtensions(membershipId: Long, partialJson: String): Int {
        val expr = when (dsl.dialect().family()) {
            SQLDialect.POSTGRES ->
                DSL.field("coalesce(extensions, '{}'::jsonb) || cast({0} as jsonb)", String::class.java, partialJson)
            else ->
                DSL.field("json_merge_patch(coalesce(extensions, json_object()), cast({0} as json))", String::class.java, partialJson)
        }
        return dsl.update(table)
            .set(t.EXTENSIONS, expr)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(membershipId).andTenantIdIfScoped(t))
            .execute()
    }

    /** 删除键（值置 null = 删除语义）。token 先全部校验，再拼装 SQL。 */
    open fun removeExtensionKeys(membershipId: Long, tokens: List<String>): Int {
        if (tokens.isEmpty()) return 0
        tokens.forEach { safeToken(it) }
        val expr = when (dsl.dialect().family()) {
            SQLDialect.POSTGRES ->
                DSL.field("extensions - " + tokens.joinToString(" - ") { "'${safeToken(it)}'" }, String::class.java)
            else ->
                DSL.field(
                    "json_remove(extensions" + tokens.joinToString("") { ", '\$.\"${safeToken(it)}\"'" } + ")",
                    String::class.java
                )
        }
        return dsl.update(table)
            .set(t.EXTENSIONS, expr)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(membershipId).andTenantIdIfScoped(t))
            .execute()
    }

    /** 字段删除级联：清理该空间全部 membership 的 token（带命中过滤避免全表写）。 */
    open fun clearExtensionKeyFromAllMemberships(tenantId: Long, spaceId: Long, token: String): Int {
        safeToken(token)
        val (setExpr, existsCond) = when (dsl.dialect().family()) {
            SQLDialect.POSTGRES ->
                DSL.field("extensions - '$token'", String::class.java) to
                    DSL.field("jsonb_exists(extensions, '$token')", Boolean::class.java)
            else ->
                DSL.field("json_remove(extensions, '\$.\"$token\"')", String::class.java) to
                    DSL.field("json_contains_path(extensions, 'one', '\$.\"$token\"')", Boolean::class.java)
        }
        return dsl.update(table)
            .set(t.EXTENSIONS, setExpr)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(existsCond)
            .execute()
    }

    /** 批量读 extensions（搜索结果/列表回填用）。null 视为 "{}"。 */
    open fun listExtensionsByIds(membershipIds: Collection<Long>): Map<Long, String> {
        if (membershipIds.isEmpty()) return emptyMap()
        return dsl.select(t.ID, t.EXTENSIONS)
            .from(table)
            .where(t.ID.`in`(membershipIds).andTenantIdIfScoped(t))
            .fetch { r -> Pair(r.value1(), r.value2() ?: "{}") }
            .toMap()
    }

    // ================================ Private Helpers ================================


    private fun prepareMembershipForInsert(entity: MembershipEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun mapMembership(record: Record): MembershipEntity {
        return MembershipEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            username = record.get(t.USERNAME),
            email = crypto.decrypt(record.get(t.EMAIL)),
            phone = crypto.decrypt(record.get(t.PHONE)),
            displayName = record.get(t.DISPLAY_NAME),
            avatarUrl = record.get(t.AVATAR_URL),
            memberType = record.get(t.MEMBER_TYPE),
            status = record.get(t.STATUS),
            isPrimary = record.get(t.IS_PRIMARY),
            externalId = record.get(t.EXTERNAL_ID),
            applicationId = record.get(t.APPLICATION_ID),
            identityId = record.get(t.IDENTITY_ID),
            contractStart = record.get(t.CONTRACT_START)?.let(::toOffsetDateTime),
            contractEnd = record.get(t.CONTRACT_END)?.let(::toOffsetDateTime),
            positionName = record.get(t.POSITION_NAME),
            positionCode = record.get(t.POSITION_CODE),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
