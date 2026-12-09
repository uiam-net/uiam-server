package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError

/**
 * 直接角色分配同步处理器（erp 用户-角色 → UIAM authz_subject_roles DIRECT 行）
 *
 * 条目形状：`{ external_id, user_external_id, role_external_id, action }`；
 * 变更检测哈希只覆盖 `user|role|action` 三元组；绑定 internal_id = authz_subject_roles.id。
 *
 * - `grant`：用户/角色经各自绑定解析（缺失 → external_mapping_not_found）；
 *   无直接分配行时 `assignToUser(createdBy = 0, spaceId = source.spaceId)`，
 *   分配行的 subject-roles id 记入绑定 internal_id；
 * - `revoke`：`removeFromUser(membershipId, roleId, spaceId)`，绑定保留（重放幂等）。
 *
 * @author UIAM Team
 */
@Service
open class RoleAssignmentSyncHandler(
    private val bindingSupport: BridgeBindingSupport,
    private val roleService: IRoleService,
    private val subjectRoleRepository: SubjectRoleRepository,
) : BridgeEntitySyncHandler {

    override val entityType: BridgeEntityType = BridgeEntityType.ROLE_ASSIGNMENT

    override fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome {
        val externalId = bindingSupport.requiredText(item, KEY_EXTERNAL_ID)
        val userExternalId = bindingSupport.requiredText(item, KEY_USER_EXTERNAL_ID)
        val roleExternalId = bindingSupport.requiredText(item, KEY_ROLE_EXTERNAL_ID)
        val action = bindingSupport.requiredText(item, KEY_ACTION)
        if (action != ACTION_GRANT && action != ACTION_REVOKE) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "action 必须是 grant|revoke: $action")
        }
        val hash = bindingSupport.assignmentHash(userExternalId, roleExternalId, action)

        // role_assignment 无自然键接管语义（绑定即事实），自然键查找传 null
        val lookup = bindingSupport.lookupBinding(source, BridgeEntityType.ROLE_ASSIGNMENT, externalId, hash, findNaturalKey = null)
        lookup.outcome?.let { return it }

        val membershipId = bindingSupport.findByExternalId(source, BridgeEntityType.USER, userExternalId)?.internalId
            ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "用户映射不存在: $userExternalId")
        val roleId = bindingSupport.findByExternalId(source, BridgeEntityType.ROLE, roleExternalId)?.internalId
            ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "角色映射不存在: $roleExternalId")
        val spaceId = source.spaceId

        return if (action == ACTION_GRANT) {
            grant(source, externalId, hash, lookup.binding, membershipId, roleId, spaceId)
        } else {
            revoke(lookup.binding, membershipId, roleId, spaceId, hash)
        }
    }

    private fun grant(
        source: IdentitySourceEntity,
        externalId: String,
        hash: String,
        binding: IdentitySourceBindingEntity?,
        membershipId: Long,
        roleId: Long,
        spaceId: Long?,
    ): BridgeUpsertOutcome {
        if (!subjectRoleRepository.findDirectAssignmentRowIds(membershipId, spaceId).containsKey(roleId)) {
            roleService.assignToUser(membershipId, roleId, CREATED_BY_SYSTEM, spaceId)
        }
        val rowId = subjectRoleRepository.findDirectAssignmentRowIds(membershipId, spaceId)[roleId]
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色分配记录未生成: $externalId")

        if (binding == null) {
            bindingSupport.insertBinding(source, BridgeEntityType.ROLE_ASSIGNMENT, externalId, rowId, hash)
            return BridgeUpsertOutcome.CREATED
        }
        // 重放/重建：绑定换指到当前 subject-roles 行（行可能被本地重建过）
        if (binding.internalId != rowId) {
            bindingSupport.updateInternalId(binding.id!!, rowId)
        }
        bindingSupport.markSynced(binding.id!!, hash)
        return BridgeUpsertOutcome.UPDATED
    }

    private fun revoke(
        binding: IdentitySourceBindingEntity?,
        membershipId: Long,
        roleId: Long,
        spaceId: Long?,
        hash: String,
    ): BridgeUpsertOutcome {
        if (binding == null) {
            // 本源从未授出过该分配：无可撤销事实，幂等视为未变更
            return BridgeUpsertOutcome.UNCHANGED
        }
        roleService.removeFromUser(membershipId, roleId, spaceId)
        // 绑定保留（不重绑内部 id）：revoke 后行被删，绑定留作源端事实记录
        bindingSupport.markSynced(binding.id!!, hash)
        return BridgeUpsertOutcome.UPDATED
    }

    private companion object {
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_USER_EXTERNAL_ID = "user_external_id"
        const val KEY_ROLE_EXTERNAL_ID = "role_external_id"
        const val KEY_ACTION = "action"
        const val ACTION_GRANT = "grant"
        const val ACTION_REVOKE = "revoke"
        const val CREATED_BY_SYSTEM = 0L
    }
}
