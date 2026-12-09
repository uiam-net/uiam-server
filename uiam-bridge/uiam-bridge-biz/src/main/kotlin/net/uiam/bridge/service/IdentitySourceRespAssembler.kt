package net.uiam.bridge.service

import org.jooq.DSLContext
import org.springframework.stereotype.Component
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.ref.SpaceRef
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS
import net.uiam.db.tables.TenantSpaces.TENANT_SPACES
import tools.jackson.databind.json.JsonMapper

/**
 * 身份源出网装配器（IdentitySourceEntity → IdentitySourceResp）
 *
 * 负责两处关联引用的批量解析（列表一次 IN 查询、详情单行查询，杜绝 N+1）：
 * - `space`（SpaceRef：tenant_spaces 的 uuid/code/name）；
 * - `client_id`（Sidecar M2M 应用 clientId，authn_applications）。
 *
 * `client_secret_masked` 不查库：`"••••••••" + 源行上的明文后 4 位尾巴`；
 * 明文密钥永不装配——`sidecar_credentials` 只由生命周期服务在颁发/轮换的当次响应补上。
 *
 * @author UIAM Team
 */
@Component
open class IdentitySourceRespAssembler(
    private val dsl: DSLContext,
) {

    private companion object {
        const val SECRET_MASK = "••••••••"

        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()
    }

    /** 单行装配（详情/生命周期返回值）。 */
    open fun toResp(entity: IdentitySourceEntity): IdentitySourceResp {
        return toRespList(listOf(entity)).first()
    }

    /** 批量装配：space 与 client_id 各一次 IN 查询。 */
    open fun toRespList(entities: List<IdentitySourceEntity>): List<IdentitySourceResp> {
        if (entities.isEmpty()) return emptyList()

        val spaces = spacesByIds(entities.mapNotNull { it.spaceId }.toSet())
        val clientIds = clientIdsByApplicationIds(entities.mapNotNull { it.sidecarApplicationId }.toSet())

        return entities.map { entity ->
            val space = entity.spaceId?.let { spaces[it] }
            val clientId = entity.sidecarApplicationId?.let { clientIds[it] }
            IdentitySourceResp(
                id = entity.uuid,
                internalId = entity.id,
                name = entity.name,
                type = entity.type,
                code = entity.code,
                status = entity.status,
                tenantId = entity.tenantId?.toString(),
                config = entity.config,
                syncEnabled = entity.syncEnabled,
                lastSyncedAt = entity.lastSyncedAt,
                createdAt = entity.createdAt,
                updatedAt = entity.updatedAt,
                space = space,
                sovereigntyMode = entity.sovereigntyMode,
                passThroughAuthEnabled = entity.passThroughAuthEnabled,
                writebackEnabled = entity.writebackEnabled,
                tunnelStatus = entity.tunnelStatus,
                lastHeartbeatAt = entity.lastHeartbeatAt,
                syncCursors = parseSyncCursors(entity.syncCursors),
                clientId = clientId,
                clientSecretMasked = entity.sidecarSecretSuffix?.let { SECRET_MASK + it },
                internalSidecarApplicationId = entity.sidecarApplicationId,
            )
        }
    }

    /** tenant_spaces 批量解析（uuid/code/name → SpaceRef）。 */
    private fun spacesByIds(spaceIds: Set<Long>): Map<Long, SpaceRef> {
        if (spaceIds.isEmpty()) return emptyMap()
        return dsl.select(TENANT_SPACES.ID, TENANT_SPACES.UUID, TENANT_SPACES.CODE, TENANT_SPACES.NAME)
            .from(TENANT_SPACES)
            .where(TENANT_SPACES.ID.`in`(spaceIds))
            .fetch { record -> record.get(TENANT_SPACES.ID) to SpaceRef(record.get(TENANT_SPACES.UUID), record.get(TENANT_SPACES.CODE), record.get(TENANT_SPACES.NAME)) }
            .toMap()
    }

    /** authn_applications 批量解析（内部 id → clientId）。 */
    private fun clientIdsByApplicationIds(applicationIds: Set<Long>): Map<Long, String> {
        if (applicationIds.isEmpty()) return emptyMap()
        return dsl.select(AUTHN_APPLICATIONS.ID, AUTHN_APPLICATIONS.CLIENT_ID)
            .from(AUTHN_APPLICATIONS)
            .where(AUTHN_APPLICATIONS.ID.`in`(applicationIds))
            .fetch { record -> record.get(AUTHN_APPLICATIONS.ID) to record.get(AUTHN_APPLICATIONS.CLIENT_ID) }
            .toMap()
    }

    /** sync_cursors JSON 列解析：宽松解析，坏 JSON 静默回 null（Task 5 manifest 同款语义）。 */
    private fun parseSyncCursors(raw: String?): Map<String, String>? = raw?.let { value ->
        runCatching {
            @Suppress("UNCHECKED_CAST")
            val parsed = JSON_MAPPER.readValue(value, Map::class.java) as Map<String, Any?>
            parsed.mapValues { (_, v) -> v?.toString() ?: "" }
        }.getOrNull()
    }
}
