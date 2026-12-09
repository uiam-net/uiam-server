package net.uiam.core.repository

import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.SpaceStatusEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.query.SpaceQuery
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.TenantSpaces
import net.uiam.core.util.validatePasskeyRpIdOnSave
import java.time.LocalDateTime

@Repository
open class SpaceRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = TenantSpaces.TENANT_SPACES
    private val table = t
    private val allFields = t.fields()

    // region Public methods

    open fun findSpaceById(id: Long): SpaceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapSpace)
    }

    open fun findSpaceByUuid(uuid: String): SpaceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapSpace)
    }

    open fun findSpaceByCode(tenantId: Long, code: String): SpaceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapSpace)
    }

    open fun listSpacesByTenant(tenantId: Long): List<SpaceEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapSpace)
    }

    open fun countSpacesByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
        )
    }

    open fun countSpacesByTenantAndStatus(tenantId: Long, status: Int): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
                .and(t.STATUS.eq(status.toShort()))
        )
    }

    open fun countSuspendedSpacesByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
                .and(t.IS_SUSPENDED.eq(true))
        )
    }

    open fun countSpacesByMode(tenantId: Long, mode: String): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
                .and(t.MODE.eq(mode))
        )
    }

    /**
     * 空间列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * SpaceRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageSpacesByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SpaceEntity> {
        var condition: Condition = activeSpaceCondition().and(t.TENANT_ID.eq(tenantId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapSpace, *allFields)
    }

    open fun searchSpaces(tenantId: Long, query: SpaceQuery): PageResult<SpaceEntity> {
        val condition = buildSpaceSearchCondition(tenantId, query)
        return dsl.pageSelect(
            table, condition, t.CREATED_AT.desc(),
            query.pageNum.toLong(), query.pageSize.toLong(), ::mapSpace, *allFields
        )
    }

    open fun listSpacesByType(tenantId: Long, type: String): List<SpaceEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(activeSpaceCondition().and(t.TENANT_ID.eq(tenantId)))
            .and(t.TYPE.eq(type))
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapSpace)
    }

    open fun listSpacesByStatus(tenantId: Long, status: String): List<SpaceEntity> {
        var condition = activeSpaceCondition().and(t.TENANT_ID.eq(tenantId))
        when (status.uppercase()) {
            SpaceStatusEnum.ACTIVE.name -> {
                condition = condition.and(t.STATUS.eq(1.toShort())).and(t.IS_SUSPENDED.ne(true))
            }

            SpaceStatusEnum.SUSPENDED.name -> {
                condition = condition.and(t.IS_SUSPENDED.eq(true))
            }

            SpaceStatusEnum.DISABLED.name -> {
                condition = condition.and(t.STATUS.eq(0.toShort())).and(t.IS_SUSPENDED.ne(true))
            }

            // 路径变量直达（GET /spaces/status/{status}）：非法值是请求问题 → 400，不能落 500
            else -> throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的状态: %s", status)
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapSpace)
    }

    open fun insertSpace(entity: SpaceEntity): Int {
        validatePasskeyRpIdOnSave(entity.passkeyRpId)
        prepareSpaceForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.TYPE, entity.type)
            .set(t.PROTECTION, entity.protection)
            .set(t.TIER, entity.tier)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.MODE, entity.mode)
            .set(t.ENABLE_ORGANIZATION, entity.enableOrganization)
            .set(t.ENABLE_PERMISSION, entity.enablePermission)
            .set(t.ENABLE_SELF_REGISTRATION, entity.enableSelfRegistration)
            .set(t.ENABLE_SOCIAL_LOGIN, entity.enableSocialLogin)
            .set(t.MODE_SWITCHED_AT, entity.modeSwitchedAt)
            .set(t.MODE_SWITCHED_BY, entity.modeSwitchedBy)
            .set(t.PASSKEY_ENABLED, entity.passkeyEnabled)
            .set(t.PASSKEY_RP_ID, entity.passkeyRpId)
            .set(t.PASSKEY_RP_NAME, entity.passkeyRpName)
            .set(t.PASSKEY_RP_ORIGIN, entity.passkeyRpOrigin)
            .set(t.PASSKEY_TIMEOUT, entity.passkeyTimeout)
            .set(t.PASSKEY_USER_VERIFICATION, entity.passkeyUserVerification)
            .set(t.PASSKEY_ATTESTATION, entity.passkeyAttestation)
            .set(t.PASSWORD_MIN_LENGTH, entity.passwordMinLength)
            .set(t.PASSWORD_MAX_LENGTH, entity.passwordMaxLength)
            .set(t.PASSWORD_REQUIRE_UPPERCASE, entity.passwordRequireUppercase)
            .set(t.PASSWORD_REQUIRE_LOWERCASE, entity.passwordRequireLowercase)
            .set(t.PASSWORD_REQUIRE_DIGIT, entity.passwordRequireDigit)
            .set(t.PASSWORD_REQUIRE_SPECIAL, entity.passwordRequireSpecial)
            .set(t.PASSWORD_BCRYPT_STRENGTH, entity.passwordBcryptStrength)
            .set(t.PASSWORD_HISTORY_COUNT, entity.passwordHistoryCount)
            .set(t.PASSWORD_EXPIRE_DAYS, entity.passwordExpireDays)
            .set(t.PASSWORD_EXPIRE_REMINDER_DAYS, entity.passwordExpireReminderDays)
            .set(t.PASSWORD_FORBID_USERNAME, entity.passwordForbidUsername)
            .set(t.PASSWORD_FORBID_COMMON, entity.passwordForbidCommon)
            .set(t.OWNER_ID, entity.ownerId)
            .set(t.IS_SUSPENDED, entity.isSuspended)
            .set(t.CREATED_AT, entity.createdAt)
            .set(t.UPDATED_AT, entity.updatedAt)
            .set(t.DELETED_AT, entity.deletedAt)
            .execute()
    }

    open fun updateSpace(entity: SpaceEntity): Int {
        validatePasskeyRpIdOnSave(entity.passkeyRpId)
        return dsl.update(table)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.TYPE, entity.type)
            .set(t.PROTECTION, entity.protection)
            .set(t.TIER, entity.tier)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.MODE, entity.mode)
            .set(t.ENABLE_ORGANIZATION, entity.enableOrganization)
            .set(t.ENABLE_PERMISSION, entity.enablePermission)
            .set(t.ENABLE_SELF_REGISTRATION, entity.enableSelfRegistration)
            .set(t.ENABLE_SOCIAL_LOGIN, entity.enableSocialLogin)
            .set(t.MODE_SWITCHED_AT, entity.modeSwitchedAt)
            .set(t.MODE_SWITCHED_BY, entity.modeSwitchedBy)
            .set(t.PASSKEY_ENABLED, entity.passkeyEnabled)
            .set(t.PASSKEY_RP_ID, entity.passkeyRpId)
            .set(t.PASSKEY_RP_NAME, entity.passkeyRpName)
            .set(t.PASSKEY_RP_ORIGIN, entity.passkeyRpOrigin)
            .set(t.PASSKEY_TIMEOUT, entity.passkeyTimeout)
            .set(t.PASSKEY_USER_VERIFICATION, entity.passkeyUserVerification)
            .set(t.PASSKEY_ATTESTATION, entity.passkeyAttestation)
            .set(t.PASSWORD_MIN_LENGTH, entity.passwordMinLength)
            .set(t.PASSWORD_MAX_LENGTH, entity.passwordMaxLength)
            .set(t.PASSWORD_REQUIRE_UPPERCASE, entity.passwordRequireUppercase)
            .set(t.PASSWORD_REQUIRE_LOWERCASE, entity.passwordRequireLowercase)
            .set(t.PASSWORD_REQUIRE_DIGIT, entity.passwordRequireDigit)
            .set(t.PASSWORD_REQUIRE_SPECIAL, entity.passwordRequireSpecial)
            .set(t.PASSWORD_BCRYPT_STRENGTH, entity.passwordBcryptStrength)
            .set(t.PASSWORD_HISTORY_COUNT, entity.passwordHistoryCount)
            .set(t.PASSWORD_EXPIRE_DAYS, entity.passwordExpireDays)
            .set(t.PASSWORD_EXPIRE_REMINDER_DAYS, entity.passwordExpireReminderDays)
            .set(t.PASSWORD_FORBID_USERNAME, entity.passwordForbidUsername)
            .set(t.PASSWORD_FORBID_COMMON, entity.passwordForbidCommon)
            .set(t.OWNER_ID, entity.ownerId)
            .set(t.IS_SUSPENDED, entity.isSuspended)
            .set(t.CREATED_AT, entity.createdAt)
            .set(t.UPDATED_AT, entity.updatedAt)
            .set(t.DELETED_AT, entity.deletedAt)
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    // endregion

    // region Private helpers

    private fun buildSpaceSearchCondition(tenantId: Long, query: SpaceQuery): Condition {
        var condition: Condition = activeSpaceCondition().and(t.TENANT_ID.eq(tenantId))

        val keywordValue = query.keyword?.trim()
        if (!keywordValue.isNullOrBlank()) {
            val keyword = "%$keywordValue%"
            condition = condition.and(t.CODE.like(keyword).or(t.NAME.like(keyword)))
        }
        if (!query.types.isNullOrEmpty()) {
            condition = condition.and(t.TYPE.`in`(query.types))
        }
        val ownerIdValue = query.ownerId
        if (!ownerIdValue.isNullOrBlank()) {
            ownerIdValue.toLongOrNull()?.let { condition = condition.and(t.OWNER_ID.eq(it)) }
        }
        if (query.status != null) {
            condition = when (query.status) {
                SpaceStatusEnum.ACTIVE -> condition.and(t.STATUS.eq(1.toShort())).and(t.IS_SUSPENDED.ne(true))
                SpaceStatusEnum.SUSPENDED -> condition.and(t.IS_SUSPENDED.eq(true))
                SpaceStatusEnum.DISABLED -> condition.and(t.STATUS.eq(0.toShort())).and(t.IS_SUSPENDED.ne(true))
                null -> condition
            }
        }
        query.createdAfter?.let {
            condition = condition.and(t.CREATED_AT.ge(it.toLocalDateTime()))
        }
        query.createdBefore?.let {
            condition = condition.and(t.CREATED_AT.le(it.toLocalDateTime()))
        }
        return condition
    }

    private fun activeSpaceCondition(): Condition = t.DELETED_AT.isNull

    private fun prepareSpaceForInsert(entity: SpaceEntity) {
        val now = LocalDateTime.now()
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

    private fun mapSpace(record: Record): SpaceEntity {
        return SpaceEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            type = record.get(t.TYPE),
            protection = record.get(t.PROTECTION) ?: "CUSTOM",
            tier = record.get(t.TIER) ?: "tenant",
            description = record.get(t.DESCRIPTION),
            status = record.get(t.STATUS)?.toInt(),
            mode = record.get(t.MODE),
            enableOrganization = record.get(t.ENABLE_ORGANIZATION) ?: false,
            enablePermission = record.get(t.ENABLE_PERMISSION) ?: true,
            enableSelfRegistration = record.get(t.ENABLE_SELF_REGISTRATION) ?: false,
            enableSocialLogin = record.get(t.ENABLE_SOCIAL_LOGIN) ?: false,
            modeSwitchedAt = record.get(t.MODE_SWITCHED_AT),
            modeSwitchedBy = record.get(t.MODE_SWITCHED_BY),
            passkeyEnabled = record.get(t.PASSKEY_ENABLED) ?: false,
            passkeyRpId = record.get(t.PASSKEY_RP_ID),
            passkeyRpName = record.get(t.PASSKEY_RP_NAME),
            passkeyRpOrigin = record.get(t.PASSKEY_RP_ORIGIN),
            passkeyTimeout = record.get(t.PASSKEY_TIMEOUT),
            passkeyUserVerification = record.get(t.PASSKEY_USER_VERIFICATION),
            passkeyAttestation = record.get(t.PASSKEY_ATTESTATION),
            passwordMinLength = record.get(t.PASSWORD_MIN_LENGTH) ?: 8,
            passwordMaxLength = record.get(t.PASSWORD_MAX_LENGTH) ?: 128,
            passwordRequireUppercase = record.get(t.PASSWORD_REQUIRE_UPPERCASE) ?: true,
            passwordRequireLowercase = record.get(t.PASSWORD_REQUIRE_LOWERCASE) ?: true,
            passwordRequireDigit = record.get(t.PASSWORD_REQUIRE_DIGIT) ?: true,
            passwordRequireSpecial = record.get(t.PASSWORD_REQUIRE_SPECIAL) ?: false,
            passwordBcryptStrength = record.get(t.PASSWORD_BCRYPT_STRENGTH) ?: 10,
            passwordHistoryCount = record.get(t.PASSWORD_HISTORY_COUNT) ?: 5,
            passwordExpireDays = record.get(t.PASSWORD_EXPIRE_DAYS) ?: 0,
            passwordExpireReminderDays = record.get(t.PASSWORD_EXPIRE_REMINDER_DAYS) ?: 7,
            passwordForbidUsername = record.get(t.PASSWORD_FORBID_USERNAME) ?: true,
            passwordForbidCommon = record.get(t.PASSWORD_FORBID_COMMON) ?: true,
            ownerId = record.get(t.OWNER_ID),
            isSuspended = record.get(t.IS_SUSPENDED) ?: false,
            createdAt = record.get(t.CREATED_AT),
            updatedAt = record.get(t.UPDATED_AT),
            deletedAt = record.get(t.DELETED_AT)
        )
    }

    // endregion
}
