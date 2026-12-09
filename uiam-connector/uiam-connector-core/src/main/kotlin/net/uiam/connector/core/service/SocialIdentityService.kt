package net.uiam.connector.core.service

import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.db.tables.ConnectorSocialBindings
import net.uiam.db.tables.IdentityIdentities
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 社交身份管理服务
 *
 * 负责社交账号绑定、解绑和查询。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Service
open class SocialIdentityService(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) : net.uiam.core.service.connector.IUserIdentityBindingQueryPort {

    private val t = ConnectorSocialBindings.CONNECTOR_SOCIAL_BINDINGS
    private val table = t
    private val allFields = t.fields()

    /**
     * 查询用户绑定的所有社交身份
     */
    open fun listByUserId(userId: Long): List<SocialIdentityEntity> =
        dsl.select(*allFields)
            .from(table)
            .where(t.USER_ID.eq(userId))
            .fetch(::mapRecord)

    /** 端口实现（offboarding P13）：绑定简报，第三方账号掩码（前 4 位 + ***） */
    override fun listBindings(userId: Long): List<net.uiam.core.service.connector.UserIdentityBindingBrief> =
        listByUserId(userId).map {
            net.uiam.core.service.connector.UserIdentityBindingBrief(
                connectorType = it.connectorType,
                accountLabel = it.providerUserId?.take(4)?.plus("***")
            )
        }

    /**
     * 根据 Connector 类型和第三方用户 ID 查询绑定
     */
    open fun findByProviderUserId(connectorType: String, providerUserId: String): SocialIdentityEntity? =
        dsl.select(*allFields)
            .from(table)
            .where(t.CONNECTOR_TYPE.eq(connectorType))
            .and(t.PROVIDER_USER_ID.eq(providerUserId))
            .limit(1)
            .fetchOne(::mapRecord)

    /**
     * 根据用户 ID 和 Connector 类型查询绑定
     */
    open fun findByUserAndType(userId: Long, connectorType: String): SocialIdentityEntity? =
        dsl.select(*allFields)
            .from(table)
            .where(t.USER_ID.eq(userId))
            .and(t.CONNECTOR_TYPE.eq(connectorType))
            .limit(1)
            .fetchOne(::mapRecord)

    /**
     * 按登录租户内解析 unionid 既有绑定（P1-2 合并解析 + D1 租户边界）。
     * join identity 归属租户过滤：企业自备主体下 unionid 只在本企业（登录空间所在
     * 租户）内合并，跨企业身份互不可见。同一 unionid 可命中多条不同 connector
     * 类型的绑定（weapp + weoa 等）。
     */
    open fun findByUnionId(unionId: String, tenantId: Long): List<SocialIdentityEntity> =
        runWithoutTenantFilter {
            val identity = IdentityIdentities.IDENTITY_IDENTITIES
            dsl.select(*allFields)
                .from(table)
                .join(identity).on(t.USER_ID.eq(identity.ID))
                .where(t.UNION_ID.eq(unionId).and(identity.TENANT_ID.eq(tenantId)))
                .fetch(::mapRecord)
        }

    /**
     * 绑定社交账号
     */
    @Transactional
    open fun bind(userId: Long, connectorType: String, userInfo: SocialUserInfo): SocialIdentityEntity {
        val existingBind = findByProviderUserId(connectorType, userInfo.providerUserId)
        if (existingBind != null) {
            throwError(
                ErrorCodeEnum.SOCIAL_IDENTITY_ALREADY_BOUND,
                if (existingBind.userId == userId) "Already bound to current user"
                else "Already bound to another user"
            )
        }

        val userBind = findByUserAndType(userId, connectorType)
        if (userBind != null) {
            throwError(
                ErrorCodeEnum.SOCIAL_IDENTITY_ALREADY_BOUND,
                "User already has a binding for this connector type"
            )
        }

        val now = OffsetDateTime.now()
        val entity = SocialIdentityEntity(
            id = snowflakeIdGenerator.nextId(),
            uuid = UuidUtils.generateV7(),
            userId = userId,
            connectorType = connectorType,
            providerUserId = userInfo.providerUserId,
            unionId = userInfo.unionId,
            nickname = userInfo.nickname,
            avatar = userInfo.avatar,
            rawUserInfo = JacksonUtils.convertJsonStr(userInfo.rawUserInfo),
            createdAt = now,
            updatedAt = now,
        )

        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.USER_ID, entity.userId)
            .set(t.CONNECTOR_TYPE, entity.connectorType)
            .set(t.PROVIDER_USER_ID, entity.providerUserId)
            .set(t.UNION_ID, entity.unionId)
            .set(t.NICKNAME, entity.nickname)
            .set(t.AVATAR, entity.avatar)
            .set(t.RAW_USER_INFO, entity.rawUserInfo)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
        return entity
    }

    /**
     * 重绑：解旧绑新（integration-scenarios 016 治理规则——绑定跟随同步侧，
     * 资源方改绑企微账号后由本方法刷新，旧 userid 不再可登录）。
     * 供批量绑定通道使用；不存在旧绑定时等价于纯新建。
     */
    @Transactional
    open fun rebind(userId: Long, connectorType: String, newProviderUserId: String): SocialIdentityEntity {
        findByUserAndType(userId, connectorType)?.let { old ->
            dsl.deleteFrom(table).where(t.ID.eq(old.id)).execute()
        }
        return bind(userId, connectorType, SocialUserInfo(providerUserId = newProviderUserId))
    }

    /**
     * 解绑社交账号
     */
    @Transactional
    open fun unbind(userId: Long, connectorType: String) {
        val entity = findByUserAndType(userId, connectorType)
            ?: throwError(ErrorCodeEnum.SOCIAL_IDENTITY_NOT_FOUND, "No binding found for $connectorType")

        dsl.deleteFrom(table)
            .where(t.ID.eq(entity.id))
            .execute()
    }

    /**
     * 按绑定行主键删除。供批量绑定通道清理历史误键行（user_id 曾被写成 membership id），
     * 用户侧解绑请走 [unbind]（带"绑定不存在"业务校验）。
     */
    @Transactional
    open fun deleteById(id: Long) {
        dsl.deleteFrom(table)
            .where(t.ID.eq(id))
            .execute()
    }

    private fun mapRecord(record: Record): SocialIdentityEntity {
        return SocialIdentityEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            userId = record.get(t.USER_ID),
            connectorType = record.get(t.CONNECTOR_TYPE),
            providerUserId = record.get(t.PROVIDER_USER_ID),
            unionId = record.get(t.UNION_ID),
            nickname = record.get(t.NICKNAME),
            avatar = record.get(t.AVATAR),
            rawUserInfo = record.get(t.RAW_USER_INFO),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
