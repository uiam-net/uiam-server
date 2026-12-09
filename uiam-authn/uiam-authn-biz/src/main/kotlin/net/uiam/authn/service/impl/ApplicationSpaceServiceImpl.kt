package net.uiam.authn.service.impl.user

import org.springframework.stereotype.Service
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.entity.ApplicationSpaceEntity
import net.uiam.authn.domain.resp.ApplicationSpaceResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.exception.throwError
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import java.time.OffsetDateTime

/**
 * 应用-空间关联服务实现（临时存根实现）
 *
 * TODO: 完整实现需要集成权限校验、过期清理等功能
 *
 * @author UIAM Team
 */
@Service
class ApplicationSpaceServiceImpl(
    private val applicationStore: ApplicationRepository,
    private val spaceService: ISpaceService,
    private val tenantService: ITenantBaseService
) : IApplicationSpaceService {

    override fun grantAccess(
        applicationId: String,
        spaceId: String,
        permissions: List<String>?,
        createdBy: Long?,
        expiresAt: OffsetDateTime?
    ): ApplicationSpaceResp {
        val applicationInternalId = resolveApplicationInternalId(applicationId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "无效的应用ID: $applicationId")
        val space = resolveSpace(spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "无效的空间ID: $spaceId")
        val spaceInternalId = space.internalId
            ?: throw IllegalArgumentException("空间内部ID缺失: $spaceId")
        val tenantInternalId = space.internalTenantId
            ?: applicationStore.findAppById(applicationInternalId)?.tenantId

        // 检查是否已存在
        val existing = applicationStore.findSpaceBinding(applicationInternalId, spaceInternalId)

        if (existing != null) {
            // 更新现有记录
            existing.permissions = permissions?.let { serializePermissions(it) }
            existing.expiresAt = expiresAt
            applicationStore.updateSpaceBinding(existing)
            return toResp(existing)
        }

        // 创建新记录
        val entity = ApplicationSpaceEntity(
            tenantId = tenantInternalId,
            applicationId = applicationInternalId,
            spaceId = spaceInternalId,
            permissions = permissions?.let { serializePermissions(it) },
            createdBy = createdBy,
            expiresAt = expiresAt,
            createdAt = OffsetDateTime.now()
        )

        applicationStore.insertSpaceBinding(entity)
        return toResp(entity)
    }

    override fun revokeAccess(applicationId: String, spaceId: String) {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return
        val spaceInternalId = resolveSpaceInternalId(spaceId) ?: return
        applicationStore.deleteSpaceBinding(applicationInternalId, spaceInternalId)
    }

    override fun getAccessibleSpaces(applicationId: String): List<SpaceResp> {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return emptyList()
        val relations = applicationStore.listActiveSpaceBindings(applicationInternalId)

        return relations.mapNotNull { relation ->
            relation.spaceId?.let { spaceService.getById(it) }
        }
    }

    override fun getAuthorizedApplications(spaceId: String): List<String> {
        val spaceInternalId = resolveSpaceInternalId(spaceId) ?: return emptyList()
        val relations = applicationStore.listSpaceBindingsBySpace(spaceInternalId)

        return relations.mapNotNull { relation ->
            relation.applicationId?.let { appId ->
                applicationStore.findAppById(appId)?.uuid
            }
        }
    }

    override fun hasAccess(applicationId: String, spaceId: String): Boolean {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return false
        val spaceInternalId = resolveSpaceInternalId(spaceId) ?: return false
        val count = applicationStore.countSpaceBinding(applicationInternalId, spaceInternalId)
        return count > 0
    }

    override fun getPermissions(applicationId: String, spaceId: String): List<String> {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return emptyList()
        val spaceInternalId = resolveSpaceInternalId(spaceId) ?: return emptyList()
        val entity = applicationStore.findSpaceBinding(applicationInternalId, spaceInternalId)
            ?: return emptyList()

        return if (entity.expiresAt == null || entity.expiresAt!! > OffsetDateTime.now()) {
            entity.permissions?.let { perms ->
                try {
                    deserializePermissions(perms)
                } catch (e: Exception) {
                    emptyList()
                }
            } ?: emptyList()
        } else {
            emptyList()
        }
    }

    override fun updatePermissions(applicationId: String, spaceId: String, permissions: List<String>) {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return
        val spaceInternalId = resolveSpaceInternalId(spaceId) ?: return
        val entity = applicationStore.findSpaceBinding(applicationInternalId, spaceInternalId) ?: return

        entity.permissions = serializePermissions(permissions)
        applicationStore.updateSpaceBinding(entity)
    }

    override fun batchGrantAccess(
        applicationId: String,
        spaceIds: List<String>,
        permissions: List<String>?,
        createdBy: Long?
    ) {
        spaceIds.forEach { spaceId ->
            grantAccess(applicationId, spaceId, permissions, createdBy, null)
        }
    }

    override fun revokeAllAccess(applicationId: String) {
        val applicationInternalId = resolveApplicationInternalId(applicationId) ?: return
        applicationStore.deleteAllSpaceBindings(applicationInternalId)
    }

    override fun cleanExpiredGrants(): Int {
        return applicationStore.deleteExpiredSpaceBindings()
    }

    private fun toResp(entity: ApplicationSpaceEntity): ApplicationSpaceResp {
        val application = entity.applicationId?.let { applicationStore.findAppById(it) }
        val space = entity.spaceId?.let { spaceService.getById(it) }
        val tenant = entity.tenantId?.let { tenantService.getById(it) }

        return ApplicationSpaceResp(
            id = entity.uuid ?: throw IllegalStateException("应用空间关联UUID为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            tenantId = tenant?.id,
            internalTenantId = entity.tenantId,
            applicationId = application?.uuid,
            internalApplicationId = entity.applicationId,
            spaceId = space?.id,
            internalSpaceId = entity.spaceId,
            permissions = entity.permissions,
            expiresAt = entity.expiresAt,
            createdAt = entity.createdAt,
            createdBy = entity.createdBy?.toString()
        )
    }

    private fun serializePermissions(permissions: List<String>): String {
        // 简单的 JSON 序列化：["perm1", "perm2"] -> ["perm1","perm2"]
        return permissions.joinToString(",", "[", "]") { "\"$it\"" }
    }

    private fun deserializePermissions(json: String): List<String> {
        // 简单的 JSON 反序列化：["perm1","perm2"] -> [perm1, perm2]
        return json.removeSurrounding("[", "]")
            .split(",")
            .map { it.removeSurrounding("\"").trim() }
            .filter { it.isNotEmpty() }
    }

    private fun resolveApplicationInternalId(applicationId: String): Long? {
        if (applicationId.isBlank()) {
            return null
        }

        val app = applicationStore.findAppByUuid(applicationId)
        if (app != null) {
            return app.id
        }

        return applicationId.toLongOrNull()
    }

    private fun resolveSpace(spaceId: String): SpaceResp? {
        if (spaceId.isBlank()) {
            return null
        }

        return spaceService.getByUuid(spaceId)
            ?: spaceId.toLongOrNull()?.let { spaceService.getById(it) }
    }

    private fun resolveSpaceInternalId(spaceId: String): Long? {
        return resolveSpace(spaceId)?.internalId
    }
}
