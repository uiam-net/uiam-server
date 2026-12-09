package net.uiam.metadata.identity.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.db.tables.IdentityAttributeValues
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.OffsetDateTime

/**
 * 述人属性值袋仓储（identity_attribute_values）：一身份一行（tenant+space+identity 唯一），
 * values 为 field_uuid → 公共形态值的 JSON 字符串；读改写在 AppService 事务内完成。
 */
@Repository
open class IdentityAttributeValueRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = IdentityAttributeValues.IDENTITY_ATTRIBUTE_VALUES

    fun findByIdentity(tenantId: Long, spaceId: Long, identityId: Long): String? =
        dsl.select(t.VALUES_JSON)
            .from(t)
            .where(t.TENANT_ID.eq(tenantId).and(t.SPACE_ID.eq(spaceId)).and(t.IDENTITY_ID.eq(identityId)))
            .fetchOne { it.value1() }

    fun upsert(tenantId: Long, spaceId: Long, identityId: Long, valuesJson: String) {
        val existing = dsl.select(t.ID)
            .from(t)
            .where(t.TENANT_ID.eq(tenantId).and(t.SPACE_ID.eq(spaceId)).and(t.IDENTITY_ID.eq(identityId)))
            .fetchOne { it.value1() }
        if (existing == null) {
            dsl.insertInto(t)
                .set(t.ID, snowflakeIdGenerator.nextId())
                .set(t.UUID, UuidUtils.generateV7())
                .set(t.TENANT_ID, tenantId)
                .set(t.SPACE_ID, spaceId)
                .set(t.IDENTITY_ID, identityId)
                .set(t.VALUES_JSON, valuesJson)
                .set(t.CREATED_AT, OffsetDateTime.now())
                .set(t.UPDATED_AT, OffsetDateTime.now())
                .execute()
        } else {
            dsl.update(t)
                .set(t.VALUES_JSON, valuesJson)
                .set(t.UPDATED_AT, OffsetDateTime.now())
                .where(t.ID.eq(existing))
                .execute()
        }
    }
}
