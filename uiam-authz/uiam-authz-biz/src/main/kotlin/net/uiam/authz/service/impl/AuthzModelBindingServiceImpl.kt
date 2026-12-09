package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.req.BindAuthzModelReq
import net.uiam.authz.domain.resp.AuthzModelBindingPreviewResp
import net.uiam.authz.domain.resp.AuthzModelBindingResp
import net.uiam.authz.domain.resp.AuthzSpaceBrief
import net.uiam.authz.engine.SpaceModelResolver
import net.uiam.authz.repository.AclEntryRepository
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.repository.SpaceAuthzModelRepository
import net.uiam.authz.service.IAuthzModelBindingService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository

/**
 * 空间授权模型绑定服务实现（多模型权限系统）
 *
 * 绑定 = 覆盖 `tenant_spaces.authz_model`；变更后按 space 及其后代级联失效
 * 解析缓存（[SpaceModelResolver.evictWithDescendants]）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class AuthzModelBindingServiceImpl(
    private val spaceRepository: SpaceRepository,
    private val spaceAuthzModelRepository: SpaceAuthzModelRepository,
    private val spaceModelResolver: SpaceModelResolver,
    private val abacPolicyRepository: AbacPolicyRepository,
    private val aclEntryRepository: AclEntryRepository,
) : IAuthzModelBindingService {

    private val logger = LoggerFactory.getLogger(AuthzModelBindingServiceImpl::class.java)

    override fun get(spaceUuid: String): AuthzModelBindingResp {
        val space = requireSpace(spaceUuid)
        val spaceId = requireNotNull(space.id) { "空间内部ID缺失: $spaceUuid" }
        val model = spaceAuthzModelRepository.findAuthzModelBySpaceId(spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在或已删除: $spaceUuid")
        return AuthzModelBindingResp(
            space = AuthzSpaceBrief(uuid = space.uuid, code = space.code, name = space.name),
            model = model,
            // 列 NOT NULL DEFAULT 'rbac'，绑定即本行值，本期恒无继承来源
            inheritedFrom = null,
        )
    }

    override fun bind(spaceUuid: String, req: BindAuthzModelReq): AuthzModelBindingResp {
        val model = AuthzModelTypeEnum.fromCode(req.model)
        throwError(
            should = model == null,
            errorCode = ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED,
            message = "不支持的授权模型（应为 rbac/abac/acl）: ${req.model}",
        )
        val space = requireSpace(spaceUuid)
        val spaceId = requireNotNull(space.id) { "空间内部ID缺失: $spaceUuid" }
        val affected = spaceAuthzModelRepository.updateAuthzModel(
            spaceId, model!!.code, RequestContext.getUserId()
        )
        throwError(
            should = affected == 0,
            errorCode = ErrorCodeEnum.SPACE_NOT_FOUND,
            message = "空间不存在或已删除: $spaceUuid",
        )
        spaceModelResolver.evictWithDescendants(spaceId)
        logger.info(
            "空间授权模型绑定变更: spaceId={}, model={}, operator={}",
            spaceId, model.code, RequestContext.getUserId()
        )
        return AuthzModelBindingResp(
            space = AuthzSpaceBrief(uuid = space.uuid, code = space.code, name = space.name),
            model = model.code,
            inheritedFrom = null,
        )
    }

    override fun preview(spaceUuid: String, req: BindAuthzModelReq): AuthzModelBindingPreviewResp {
        val target = AuthzModelTypeEnum.fromCode(req.model)
        throwError(
            should = target == null,
            errorCode = ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED,
            message = "不支持的授权模型（应为 rbac/abac/acl）: ${req.model}",
        )
        val space = requireSpace(spaceUuid)
        val spaceId = requireNotNull(space.id) { "空间内部ID缺失: $spaceUuid" }
        val currentModel = spaceAuthzModelRepository.findAuthzModelBySpaceId(spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在或已删除: $spaceUuid")
        val switching = !currentModel.equals(requireNotNull(target).code, ignoreCase = true)
        val tenantId = RequestContext.requireTenantId()

        // 就绪度存量（目标模型的判定输入；abac 计数走缓存热路径同源查询）
        val abacCount = abacPolicyRepository.findActivePolicies(tenantId, spaceId).size
        val aclCount = aclEntryRepository.countActiveEntries(tenantId, spaceId)

        val notices = buildNotices(currentModel, target.code, switching, abacCount, aclCount)
        return AuthzModelBindingPreviewResp(
            space = AuthzSpaceBrief(uuid = space.uuid, code = space.code, name = space.name),
            currentModel = currentModel,
            targetModel = target.code,
            switching = switching,
            abacPolicyCount = abacCount,
            aclEntryCount = aclCount,
            notices = notices,
        )
    }

    /** 预检提示（面向管理员；服务端生成中文文案，console 直接展示） */
    private fun buildNotices(
        currentModel: String,
        targetModel: String,
        switching: Boolean,
        abacCount: Int,
        aclCount: Int,
    ): List<String> {
        if (!switching) {
            return listOf("目标模型与当前绑定一致，本次操作不会改变判定行为。")
        }
        val notices = mutableListOf<String>()
        when (targetModel) {
            AuthzModelTypeEnum.ABAC.code -> {
                if (abacCount == 0) {
                    notices += "警告：该作用域当前没有任何启用的 ABAC 策略，切换后所有权限判定将 fail-closed 拒绝（零放行）。请先创建策略再切换。"
                } else {
                    notices += "该作用域现有 $abacCount 条启用的 ABAC 策略将立即生效（deny-override 组合）。"
                }
                notices += "切离 rbac 后，角色的 PERM_/ROLE_ authorities 快路径不再作为判定依据，以策略引擎结果为准。"
            }
            AuthzModelTypeEnum.ACL.code -> {
                notices += "ACL 按资源定位条目：该租户现有 $aclCount 条启用条目（含租户全局），未配置条目的资源将 fail-closed 拒绝。"
                notices += "切离 rbac 后，角色的 PERM_/ROLE_ authorities 快路径不再作为判定依据，以条目引擎结果为准。"
            }
            AuthzModelTypeEnum.RBAC.code -> {
                notices += "切回 rbac 后恢复存量角色体系判定：scope 通配与超管绕过语义立即生效，ABAC 策略/ACL 条目保留但不参与判定。"
            }
        }
        // 离开 rbac 的通用影响（切到 abac/acl 都已含 authorities 提示，此处补历史缓存面）
        if (targetModel != AuthzModelTypeEnum.RBAC.code) {
            notices += "正在使用权限缓存的操作方（如网关内省）不受影响；所有判定实时按新模型执行。"
        }
        return notices
    }

    private fun requireSpace(spaceUuid: String) =
        spaceRepository.findSpaceByUuid(spaceUuid)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: $spaceUuid")
}
