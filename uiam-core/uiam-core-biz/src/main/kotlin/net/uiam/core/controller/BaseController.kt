package net.uiam.core.controller

import org.slf4j.LoggerFactory
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import org.springframework.web.bind.annotation.RestController

/**
 * Controller 基类
 *
 * 提供通用的 Controller 基础功能：
 * - 统一的响应格式
 * - 租户数据隔离
 * - 通用的辅助方法
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
/** 文件级私有：子类控制器普遍自带同名 `logger`，放在基类里会被遮蔽 */
private val logger = LoggerFactory.getLogger(BaseController::class.java)

@RestController
abstract class BaseController {

    /**
     * 获取当前用户ID
     */
    protected fun getCurrentUserId(): String? {
        return SecurityUtils.getCurrentUserId()
    }

    /**
     * 获取当前租户ID
     */
    protected fun getCurrentTenantId(): String? {
        return SecurityUtils.getCurrentTenantId()
    }

    /**
     * 获取当前租户ID（必须存在）
     *
     * @return 租户ID
     * @throws ProblemException tenant_context_required（401）如果租户ID未设置
     */
    protected fun requireCurrentTenantId(): String {
        return getCurrentTenantId()
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户ID")
    }

    /**
     * 获取当前管理员ID
     *
     * @return 管理员ID
     * @throws ProblemException authentication_failed（401）如果用户未认证
     */
    protected fun getCurrentAdminId(): String {
        return getCurrentUserId()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "用户未认证")
    }

    /**
     * 验证租户访问权限
     *
     * 确保资源的租户与当前用户的租户一致，防止跨租户访问。
     *
     * 入参是**内部**租户 id（Long，Resp 的 `internalTenantId`）：Resp 对外的 `tenantId` 是 uuid
     * （uuid-only 契约），与上下文里的数字 id 永远不等——2026-08 uuid-only 迁移后
     * `OrganizationController` 曾因直接比对 uuid 而对租户管理员一律 403。用类型把这种误用挡在编译期。
     *
     * @param resourceTenantId 资源所属租户的内部 id；为空视为不属于当前租户
     * @throws ProblemException tenant_context_required（401）当前租户缺失；tenant_mismatch（403）租户不匹配
     */
    protected fun validateTenantAccess(resourceTenantId: Long?) {
        val currentTenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户ID")
        if (resourceTenantId == null || resourceTenantId != currentTenantId) {
            logger.warn("跨租户访问被拒绝: resourceTenantId={}, currentTenantId={}", resourceTenantId, currentTenantId)
            throwError(ErrorCodeEnum.TENANT_MISMATCH, "无权访问其他租户的数据")
        }
    }
}
