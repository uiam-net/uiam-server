package net.uiam.bridge.scim

import org.jooq.DSLContext
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.db.tables.IdentityGroups.IDENTITY_GROUPS
import net.uiam.db.tables.IdentityMemberships.IDENTITY_MEMBERSHIPS
import net.uiam.db.tables.IdentitySourceBindings.IDENTITY_SOURCE_BINDINGS
import tools.jackson.databind.json.JsonMapper

internal data class ScimPage(val ids: List<String>, val total: Int)

@Repository
internal class ScimDirectoryRepository(private val dsl: DSLContext, private val jsonMapper: JsonMapper) {
    private val binding = IDENTITY_SOURCE_BINDINGS
    private val users = IDENTITY_MEMBERSHIPS
    private val groups = IDENTITY_GROUPS
    private val equality = Regex("""([A-Za-z]+)\s+eq\s+("(?:[^"\\]|\\.)*"|true|false)""", RegexOption.IGNORE_CASE)

    fun list(source: IdentitySourceEntity, type: BridgeEntityType, filter: String?, start: Int, count: Int): ScimPage {
        val isUser = type == BridgeEntityType.USER
        val table = if (isUser) {
            binding.join(users).on(binding.INTERNAL_ID.eq(users.ID)
                .and(binding.TENANT_ID.eq(users.TENANT_ID)).and(binding.SPACE_ID.eq(users.SPACE_ID))
                .and(users.DELETED_AT.isNull))
        } else {
            binding.join(groups).on(binding.INTERNAL_ID.eq(groups.ID)
                .and(binding.TENANT_ID.eq(groups.TENANT_ID)).and(binding.SPACE_ID.eq(groups.SPACE_ID))
                .and(groups.DELETED_AT.isNull))
        }
        val condition = binding.SOURCE_ID.eq(source.id)
            .and(binding.TENANT_ID.eq(source.tenantId))
            .and(binding.SPACE_ID.eq(source.spaceId))
            .and(binding.ENTITY_TYPE.eq(type.code))
            .and(filterCondition(filter, isUser))
        val total = dsl.fetchCount(dsl.selectOne().from(table).where(condition))
        val ids = if (count == 0 || start > total) emptyList() else {
            dsl.select(binding.UUID).from(table).where(condition)
                .orderBy(binding.UUID.asc()).limit(count).offset(start - 1).fetch(binding.UUID).filterNotNull()
        }
        return ScimPage(ids, total)
    }

    private fun filterCondition(filter: String?, isUser: Boolean): org.jooq.Condition {
        if (filter.isNullOrBlank()) return DSL.noCondition()
        if (filter.length > 1024) ScimPayload.invalid("invalidFilter", "Filter exceeds 1024 characters")
        val (attribute, value) = equality.matchEntire(filter.trim())?.destructured
            ?: ScimPayload.invalid("invalidFilter", "Only equality filters on supported attributes are available")
        val field = attribute.lowercase(java.util.Locale.ROOT)
        if (field == "active" && isUser && value in setOf("true", "false")) {
            return if (value == "true") users.STATUS.eq(1) else users.STATUS.ne(1)
        }
        if (!value.startsWith('"')) ScimPayload.invalid("invalidFilter", "Expected a quoted filter value")
        val string = runCatching { jsonMapper.readValue(value, String::class.java) }.getOrNull()
            ?: ScimPayload.invalid("invalidFilter", "Invalid filter value")
        return when {
            field == "id" -> binding.UUID.eq(string)
            field == "externalid" -> binding.EXTERNAL_ID.eq(ScimIdentityProvisioning.externalKey(string))
            field == "username" && isUser -> users.USERNAME.equalIgnoreCase(string)
            field == "displayname" -> (if (isUser) users.DISPLAY_NAME else groups.NAME).equalIgnoreCase(string)
            else -> ScimPayload.invalid("invalidFilter", "Unsupported filter attribute")
        }
    }
}
