package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.CredentialEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.IdentityCredentials
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class CredentialRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityCredentials.IDENTITY_CREDENTIALS
    private val table = t
    private val allFields = t.fields()

    open fun findById(id: Long): CredentialEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id))
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    open fun findByUuid(uuid: String): CredentialEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    open fun findByUuidOrId(credentialId: String): CredentialEntity? {
        val internalId = credentialId.toLongOrNull()
        if (internalId != null) {
            return findById(internalId)
        }
        return findByUuid(credentialId)
    }

    open fun findByIdentifierAndType(
        identifier: String,
        credentialType: String,
        tenantId: Long?
    ): List<CredentialEntity> {
        var condition: Condition = t.IDENTIFIER.eq(identifier)
            .and(t.CREDENTIAL_TYPE.eq(credentialType))

        if (tenantId != null) {
            condition = condition.and(t.TENANT_ID.eq(tenantId))
        }

        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .fetch(::mapToEntity)
    }

    open fun findByIdentifierAndCredentialType(
        identifier: String,
        credentialType: String
    ): CredentialEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.IDENTIFIER.eq(identifier))
            .and(t.CREDENTIAL_TYPE.eq(credentialType))
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    open fun findByMembershipId(membershipId: Long, credentialType: String): CredentialEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.CREDENTIAL_TYPE.eq(credentialType))
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    /** 按 membership 集合批量取密码凭证（跨租户登录一次查询代替 N 次，bcrypt 本身无法批量）。 */
    open fun findByMembershipIdsAndType(membershipIds: Collection<Long>, credentialType: String): List<CredentialEntity> {
        if (membershipIds.isEmpty()) {
            return emptyList()
        }
        return dsl.select(*allFields)
            .from(table)
            .where(t.MEMBERSHIP_ID.`in`(membershipIds))
            .and(t.CREDENTIAL_TYPE.eq(credentialType))
            .fetch(::mapToEntity)
    }

    open fun countActiveApiKeysByCreatedBy(createdBy: Long): Long {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.CREATED_BY.eq(createdBy))
                .and(t.CREDENTIAL_TYPE.eq(CredentialEntity.TYPE_PERSONAL_API_KEY))
                .and(t.STATUS.eq(CredentialEntity.STATUS_ACTIVE))
                .and(t.DELETED_AT.isNull)
        ).toLong()
    }

    open fun listApiKeysByCreatedBy(createdBy: Long): List<CredentialEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.CREATED_BY.eq(createdBy))
            .and(t.CREDENTIAL_TYPE.eq(CredentialEntity.TYPE_PERSONAL_API_KEY))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapToEntity)
    }

    /**
     * 个人 API Key 列表（统一查询标准入口，/v1/user/apikeys）。
     *
     * 基线谓词（createdBy 管理隔离 + 凭证类型 + 软删）在仓储层强制追加，
     * [extraCondition] 是 ApiKeyRsqlFilterAdapter 编译产物（filter），二者 AND——
     * 创建者边界不可被查询语言覆盖。排序经 [SortField] 白名单映射传入，
     * 默认由调用方传 DEFAULT_SORT。
     */
    open fun pageApiKeysByFilter(
        createdBy: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<CredentialEntity> {
        var condition: Condition = t.CREATED_BY.eq(createdBy)
            .and(t.CREDENTIAL_TYPE.eq(CredentialEntity.TYPE_PERSONAL_API_KEY))
            .and(t.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapToEntity, *allFields)
    }

    open fun findActiveApiKeyByUuid(uuid: String): CredentialEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .and(t.CREDENTIAL_TYPE.eq(CredentialEntity.TYPE_PERSONAL_API_KEY))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    open fun countActiveMfaByMembershipId(membershipId: Long): Long {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.MEMBERSHIP_ID.eq(membershipId))
                .and(t.CREDENTIAL_TYPE.eq("MFA_TOTP"))
                .and(t.STATUS.eq(CredentialEntity.STATUS_ACTIVE))
                .and(t.DELETED_AT.isNull)
        ).toLong()
    }

    open fun listActiveApiKeys(): List<CredentialEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.CREDENTIAL_TYPE.eq(CredentialEntity.TYPE_PERSONAL_API_KEY))
            .and(t.STATUS.eq(CredentialEntity.STATUS_ACTIVE))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapToEntity)
    }

    open fun insert(entity: CredentialEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SCOPE_TYPE, entity.scopeType)
            .set(t.CREDENTIAL_TYPE, entity.credentialType)
            .set(t.IDENTIFIER, entity.identifier)
            .set(t.SECRET_HASH, entity.secretHash)
            .set(t.SECRET_METADATA, entity.secretMetadata)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(t.STATUS, entity.status)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: CredentialEntity): Int {
        return dsl.update(table)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SCOPE_TYPE, entity.scopeType)
            .set(t.CREDENTIAL_TYPE, entity.credentialType)
            .set(t.IDENTIFIER, entity.identifier)
            .set(t.SECRET_HASH, entity.secretHash)
            .set(t.SECRET_METADATA, entity.secretMetadata)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(t.STATUS, entity.status)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id))
            .execute()
    }

    private fun prepareForInsert(entity: CredentialEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        val now = OffsetDateTime.now()
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun mapToEntity(record: Record): CredentialEntity {
        return CredentialEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            membershipId = record.get(t.MEMBERSHIP_ID),
            tenantId = record.get(t.TENANT_ID),
            scopeType = record.get(t.SCOPE_TYPE),
            credentialType = record.get(t.CREDENTIAL_TYPE),
            identifier = record.get(t.IDENTIFIER),
            secretHash = record.get(t.SECRET_HASH),
            secretMetadata = record.get(t.SECRET_METADATA),
            isPrimary = record.get(t.IS_PRIMARY),
            expiresAt = record.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
            lastUsedAt = record.get(t.LAST_USED_AT)?.let(::toOffsetDateTime),
            status = record.get(t.STATUS),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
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
