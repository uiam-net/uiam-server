package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.LoginAttemptEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.SecurityLoginAttempts
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class LoginAttemptRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = SecurityLoginAttempts.SECURITY_LOGIN_ATTEMPTS
    private val table = t
    private val allFields = t.fields()

    open fun insert(entity: LoginAttemptEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.USERNAME, entity.username)
            .set(t.LOGIN_TYPE, entity.loginType)
            .set(t.SUCCESS, entity.success)
            .set(t.FAILURE_REASON, entity.failureReason)
            .set(t.IP_ADDRESS, entity.ipAddress)
            .set(t.USER_AGENT, entity.userAgent)
            .set(t.DEVICE_FINGERPRINT, entity.deviceFingerprint)
            .set(t.ATTEMPT_TIME, toLocalDateTime(entity.attemptTime!!))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt!!))
            .execute()
    }

    open fun countFailedAttemptsSince(username: String, tenantId: Long?, since: OffsetDateTime): Long {
        var condition: Condition = t.USERNAME.eq(username)
            .and(t.SUCCESS.eq(false))
            .and(t.ATTEMPT_TIME.ge(toLocalDateTime(since)))
        if (tenantId != null) {
            condition = condition.and(t.TENANT_ID.eq(tenantId))
        }
        return dsl.fetchCount(
            dsl.selectOne().from(table).where(condition)
        ).toLong()
    }

    open fun countFailedAttemptsByIpSince(ipAddress: String, since: OffsetDateTime): Long {
        val condition: Condition = t.IP_ADDRESS.eq(ipAddress)
            .and(t.SUCCESS.eq(false))
            .and(t.ATTEMPT_TIME.ge(toLocalDateTime(since)))
        return dsl.fetchCount(
            dsl.selectOne().from(table).where(condition)
        ).toLong()
    }

    open fun listByUsername(username: String, tenantId: Long?, limit: Int = 50): List<LoginAttemptEntity> {
        var condition: Condition = t.USERNAME.eq(username)
        if (tenantId != null) {
            condition = condition.and(t.TENANT_ID.eq(tenantId))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.ATTEMPT_TIME.desc())
            .limit(limit)
            .fetch(::mapToEntity)
    }

    open fun listByIpAddress(ipAddress: String, since: OffsetDateTime, limit: Int = 100): List<LoginAttemptEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.IP_ADDRESS.eq(ipAddress))
            .and(t.ATTEMPT_TIME.ge(toLocalDateTime(since)))
            .orderBy(t.ATTEMPT_TIME.desc())
            .limit(limit)
            .fetch(::mapToEntity)
    }

    /**
     * 租户内时间窗失败登录次数（security-digest P5）。
     * 仅统计 tenant_id 显式等于该租户的行；跨租户路径（tenant_id=0/null）不计入，
     * 这类攻击以全局哨兵告警形态呈现。
     */
    open fun countFailedByTenantSince(tenantId: Long, since: OffsetDateTime): Long {
        return dsl.fetchCount(
            dsl.selectOne().from(table)
                .where(t.TENANT_ID.eq(tenantId))
                .and(t.SUCCESS.eq(false))
                .and(t.ATTEMPT_TIME.ge(toLocalDateTime(since)))
        ).toLong()
    }

    /**
     * 查找用户名最近一次失败的登录尝试
     */
    open fun findLatestFailureByUsername(username: String): LoginAttemptEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.USERNAME.eq(username))
            .and(t.SUCCESS.eq(false))
            .orderBy(t.ATTEMPT_TIME.desc())
            .limit(1)
            .fetchOne(::mapToEntity)
    }

    /**
     * 删除指定时间之前的登录尝试记录
     */
    open fun deleteOldAttempts(before: OffsetDateTime): Int {
        return dsl.deleteFrom(table)
            .where(t.ATTEMPT_TIME.lt(toLocalDateTime(before)))
            .execute()
    }

    /**
     * 删除指定用户名的失败登录尝试记录
     */
    open fun deleteFailedAttemptsByUsername(username: String, tenantId: Long?): Int {
        var condition: Condition = t.USERNAME.eq(username)
            .and(t.SUCCESS.eq(false))
        if (tenantId != null) {
            condition = condition.and(t.TENANT_ID.eq(tenantId))
        }
        return dsl.deleteFrom(table)
            .where(condition)
            .execute()
    }

    private fun prepareForInsert(entity: LoginAttemptEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        val now = OffsetDateTime.now()
        if (entity.attemptTime == null) {
            entity.attemptTime = now
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
    }

    private fun mapToEntity(record: Record): LoginAttemptEntity {
        return LoginAttemptEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            username = record.get(t.USERNAME),
            loginType = record.get(t.LOGIN_TYPE),
            success = record.get(t.SUCCESS) ?: false,
            failureReason = record.get(t.FAILURE_REASON),
            ipAddress = record.get(t.IP_ADDRESS),
            userAgent = record.get(t.USER_AGENT),
            deviceFingerprint = record.get(t.DEVICE_FINGERPRINT),
            attemptTime = record.get(t.ATTEMPT_TIME)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime): LocalDateTime {
        return dateTime.toLocalDateTime()
    }
}
