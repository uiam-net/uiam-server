package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.req.PermissionUpdateReq
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError

/**
 * 权限同步处理器（erp 权限点 → UIAM 租户权限）
 *
 * 条目形状：`{ external_id, code, name, type, path?, method? }`；type 白名单
 * `api|menu|button|tool`（其余 → validation_error）。创建走 `createTenantPermission`
 * （租户/空间取自 RequestContext，由 BridgeSyncRunner 预置）；更新只动 name/path/method。
 *
 * @author UIAM Team
 */
@Service
open class PermissionSyncHandler(
    private val bindingSupport: BridgeBindingSupport,
    private val tenantPermissionService: ITenantPermissionService,
    private val permissionRepository: PermissionRepository,
) : BridgeEntitySyncHandler {

    override val entityType: BridgeEntityType = BridgeEntityType.PERMISSION

    override fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome {
        // 权限是租户+空间作用域对象（createTenantPermission 走 requireSpaceId）：
        // 源未绑定空间时按条目业务失败，而不是落到 invalid_parameter
        if (source.spaceId == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源未绑定空间，无法同步权限: ${item[KEY_EXTERNAL_ID]}")
        }
        val externalId = bindingSupport.requiredText(item, KEY_EXTERNAL_ID)
        val code = bindingSupport.requiredText(item, KEY_CODE)
        val name = bindingSupport.requiredText(item, KEY_NAME)
        val type = bindingSupport.requiredText(item, KEY_TYPE)
        if (type !in ALLOWED_TYPES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "权限类型必须是 api/menu/button/tool 之一: $type")
        }
        val path = bindingSupport.text(item, KEY_PATH)
        val method = bindingSupport.text(item, KEY_METHOD)
        val hash = bindingSupport.payloadHash(item)
        val tenantId = requireNotNull(source.tenantId)

        val lookup = bindingSupport.lookupBinding(source, BridgeEntityType.PERMISSION, externalId, hash) {
            permissionRepository.findByCode(tenantId, code)?.id
        }
        lookup.outcome?.let { return it }

        val binding = lookup.binding
        if (binding == null) {
            val created = tenantPermissionService.createTenantPermission(
                PermissionCreateReq(code = code, name = name, type = type, path = path, method = method),
            )
            val internalId = created.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "权限内部ID缺失: $externalId")
            bindingSupport.insertBinding(source, BridgeEntityType.PERMISSION, externalId, internalId, hash)
            return BridgeUpsertOutcome.CREATED
        }

        // 更新 / 接管：只盖写 name/path/method（内部 id 反查 uuid 出网）
        val internalId = binding.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "绑定内部ID缺失: $externalId")
        val permissionUuid = permissionRepository.findById(internalId)?.uuid
            ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "绑定的权限不存在: $externalId")
        tenantPermissionService.updateTenantPermission(
            permissionUuid,
            PermissionUpdateReq(name = name, path = path, method = method),
        )
        bindingSupport.markSynced(binding.id!!, hash)
        return BridgeUpsertOutcome.UPDATED
    }

    private companion object {
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_CODE = "code"
        const val KEY_NAME = "name"
        const val KEY_TYPE = "type"
        const val KEY_PATH = "path"
        const val KEY_METHOD = "method"
        val ALLOWED_TYPES = setOf("api", "menu", "button", "tool")
    }
}
