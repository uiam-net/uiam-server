package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError

/**
 * 角色同步处理器（erp 角色 → UIAM 角色）
 *
 * 条目形状：`{ external_id, code, name, description?, permission_codes?, status }`
 *
 * `permission_codes` 键存在（含空数组）即全量绑定：每个 code 解析为源租户内权限 uuid 后
 * `assignPermissions`（未知 code → external_mapping_not_found，条目失败）。
 * `status`（active|disabled）经 [IRoleService.updateStatus] 定点落库：新建声明 disabled 时创建后补写，
 * 更新时仅当键存在且与服务侧报告值不同才写（幂等由服务层兜底）。
 * 条目不携带父角色/基数上限：更新时按服务侧现值回传 `parentRoleUuid` / `maxMembers`，
 * 不让 update 的全量语义清掉 RBAC1 继承链与 RBAC2 基数。
 *
 * @author UIAM Team
 */
@Service
open class RoleSyncHandler(
    private val bindingSupport: BridgeBindingSupport,
    private val roleService: IRoleService,
    private val permissionRepository: PermissionRepository,
) : BridgeEntitySyncHandler {

    override val entityType: BridgeEntityType = BridgeEntityType.ROLE

    override fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome {
        val externalId = bindingSupport.requiredText(item, KEY_EXTERNAL_ID)
        val code = bindingSupport.requiredText(item, KEY_CODE)
        val name = bindingSupport.requiredText(item, KEY_NAME)
        val description = bindingSupport.text(item, KEY_DESCRIPTION)
        val hash = bindingSupport.payloadHash(item)
        val tenantId = requireNotNull(source.tenantId)

        val lookup = bindingSupport.lookupBinding(source, BridgeEntityType.ROLE, externalId, hash) {
            roleService.getByCode(tenantId, code)?.internalId
        }
        lookup.outcome?.let { return it }

        // permission_codes 先解析（纯读，未知 code → 条目失败，不做任何写入）
        val permissionUuids = resolvePermissionCodes(tenantId, item)
        val statusInt = bindingSupport.statusInt(item)

        val binding = lookup.binding
        val roleId: Long = if (binding == null) {
            val created = roleService.create(CreateRoleReq(tenantId = tenantId, name = name, code = code))
            val internalId = created.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色内部ID缺失: $externalId")
            // 新建角色缺省 active；条目声明 disabled 才补状态写（updateStatus 与 create 同批事务）
            if (statusInt == STATUS_DISABLED) {
                roleService.updateStatus(internalId, STATUS_DISABLED)
            }
            bindingSupport.insertBinding(source, BridgeEntityType.ROLE, externalId, internalId, hash)
            internalId
        } else {
            val internalId = binding.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "绑定内部ID缺失: $externalId")
            // 角色条目不携带父角色/基数上限：按服务侧现值回传，避免 update 的全量语义把
            // RBAC1 继承链（parent_role_id）与 RBAC2 基数（max_members）清掉
            val existing = roleService.getById(internalId)
            roleService.update(
                UpdateRoleReq(
                    id = internalId,
                    name = name,
                    code = code,
                    parentRoleUuid = existing?.parentRoleUuid,
                    maxMembers = existing?.maxMembers,
                    dataScope = null,
                    dataScopeOrgIds = null,
                    isDefault = null,
                    description = description,
                    sort = null,
                    remark = null,
                ),
            )
            // 状态：键存在且与服务侧报告值不同才走定点 updateStatus（幂等由服务层兜底）
            val currentStatus = existing?.status
            if (statusInt != null && statusInt != currentStatus) {
                roleService.updateStatus(internalId, statusInt)
            }
            bindingSupport.markSynced(binding.id!!, hash)
            internalId
        }

        // permission_codes 键存在（含空数组）即全量绑定
        permissionUuids?.let { roleService.assignPermissions(roleId, it, null) }
        return if (binding == null) BridgeUpsertOutcome.CREATED else BridgeUpsertOutcome.UPDATED
    }

    /** permission_codes 键存在（含空数组）时解析为源租户权限 uuid 列表；键缺失返回 null。 */
    private fun resolvePermissionCodes(tenantId: Long, item: Map<String, Any?>): List<String>? =
        bindingSupport.stringList(item, KEY_PERMISSION_CODES)?.map { code ->
            permissionRepository.findByCode(tenantId, code)?.uuid
                ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "权限映射不存在: $code")
        }

    private companion object {
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_CODE = "code"
        const val KEY_NAME = "name"
        const val KEY_DESCRIPTION = "description"
        const val KEY_PERMISSION_CODES = "permission_codes"
        const val STATUS_DISABLED = 0
    }
}
