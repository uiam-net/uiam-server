package net.uiam.authz.security

import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.service.IPermissionService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.exception.PermissionDeniedException
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component

/**
 * 数据权限 AOP 切面（@RequiresDataPermission 的唯一执行方）
 *
 * 拦截标 注解的方法，按 [IPermissionService.getUserDataScope]（@Cacheable）计算出的
 * 数据范围在结果层过滤：
 * - ALL → 放行；SELF → 按 column 判归属；DEPT/CUSTOM → 按 deptColumn 判组织可见性，
 *   或（orgArgIndex >= 0）对组织参数做整体门禁。
 * - 单对象不满足 → 403；列表/分页 → 行过滤（分页 total 保持过滤前值，见注解 KDoc 权衡说明）。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Aspect
@Component
class DataPermissionAspect(
    private val permissionContext: PermissionContext,
    private val permissionService: IPermissionService
) {

    private val logger = LoggerFactory.getLogger(DataPermissionAspect::class.java)

    /**
     * 拦截带 @RequiresDataPermission 注解的方法
     */
    @Around("@annotation(requiresDataPermission)")
    fun filterDataByPermission(
        joinPoint: ProceedingJoinPoint,
        requiresDataPermission: RequiresDataPermission
    ): Any? {
        val userId = permissionContext.getCurrentUserId()
        val userIdLong = userId?.toLongOrNull()

        // 系统管理员直接放行（forceCheck 可强制检查）
        if (!requiresDataPermission.forceCheck && userId != null && permissionContext.isUserSuperAdmin(userId)) {
            return joinPoint.proceed()
        }

        if (userIdLong == null) {
            throw PermissionDeniedException("用户未认证")
        }

        val scope = try {
            permissionService.getUserDataScope(userIdLong)
        } catch (e: Exception) {
            // fail-closed：数据范围算不出来时拒绝而非放行
            logger.error("加载数据范围失败，拒绝访问: userId={}", userId, e)
            throw PermissionDeniedException("数据范围不可用")
        }

        return when (scope.type) {
            null, DataScopeEnum.ALL -> joinPoint.proceed()

            DataScopeEnum.SELF -> {
                if (requiresDataPermission.column.isBlank()) {
                    throw IllegalStateException(
                        "@RequiresDataPermission 配置错误：scope=SELF 需要声明 column"
                    )
                }
                proceedAndFilter(joinPoint) { row -> isSelfRow(row, scope, requiresDataPermission.column) }
            }

            DataScopeEnum.DEPT_ONLY, DataScopeEnum.DEPT_AND_SUB, DataScopeEnum.CUSTOM -> {
                // 组织参数整体门禁：参数组织在可见集内 → 放行整批；否则 403
                if (requiresDataPermission.orgArgIndex >= 0) {
                    val orgUuid = joinPoint.args.getOrNull(requiresDataPermission.orgArgIndex)?.toString()
                    if (orgUuid == null || orgUuid !in scope.deptIds) {
                        logger.debug("组织不在可见范围: userId={}, orgUuid={}, visible={}", userId, orgUuid, scope.deptIds)
                        throw PermissionDeniedException("无权访问该组织的数据")
                    }
                    return joinPoint.proceed()
                }
                when {
                    // 行带组织维度：按组织可见集过滤
                    requiresDataPermission.deptColumn.isNotBlank() ->
                        proceedAndFilter(joinPoint) { row -> isDeptRow(row, scope, requiresDataPermission.deptColumn) }

                    // 行无组织维度（如审计日志按 actor 记录）：部门范围 ⊇ 本人，降级按 SELF 列过滤（欠暴露方向安全）
                    requiresDataPermission.column.isNotBlank() -> {
                        logger.debug(
                            "行无组织维度，DEPT 档降级按本人过滤: userId={}, scope={}", userId, scope.type
                        )
                        proceedAndFilter(joinPoint) { row -> isSelfRow(row, scope, requiresDataPermission.column) }
                    }

                    else -> throw IllegalStateException(
                        "@RequiresDataPermission 配置错误：scope=${scope.type} 需要声明 column/deptColumn 或 orgArgIndex"
                    )
                }
            }
        }
    }

    /** 执行原方法并按谓词过滤结果（List/PageResult 过滤行，单对象不满足抛 403） */
    private fun proceedAndFilter(joinPoint: ProceedingJoinPoint, keep: (Any) -> Boolean): Any? {
        val result = joinPoint.proceed() ?: return null

        if (result is PageResult<*>) {
            @Suppress("UNCHECKED_CAST")
            val filtered = result.data.filterNotNull().filter(keep) as List<Any>
            // 首期权衡：total 保持过滤前值（见 RequiresDataPermission KDoc）
            return PageResult.of(filtered, result.pagination.total, result.pagination.page, result.pagination.size)
        }

        if (result is List<*>) {
            return result.filterNotNull().filter(keep)
        }

        return if (keep(result)) {
            result
        } else {
            throw PermissionDeniedException("无权访问该数据")
        }
    }

    /** SELF 归属判定：column 字段值字符串化后等于当前用户标识 */
    private fun isSelfRow(row: Any, scope: DataScopeResult, column: String): Boolean {
        val value = readField(row, column) ?: return false
        return value.toString() == scope.userId
    }

    /** DEPT/CUSTOM 归属判定：deptColumn 字段值在可见组织 uuid 集内（字段为集合时任一命中即可） */
    private fun isDeptRow(row: Any, scope: DataScopeResult, deptColumn: String): Boolean {
        val value = readField(row, deptColumn) ?: return false
        return when (value) {
            is Collection<*> -> value.any { it?.toString() in scope.deptIds }
            else -> value.toString() in scope.deptIds
        }
    }

    /** 反射读取字段（含 @JsonIgnore 内部字段）；读取失败按 fail-closed 处理（返回 null → 行被过滤） */
    private fun readField(obj: Any, name: String): Any? {
        return try {
            val field = obj::class.java.getDeclaredField(name)
            field.isAccessible = true
            field.get(obj)
        } catch (e: Exception) {
            logger.warn("数据权限字段读取失败（行将被过滤）: class={}, field={}", obj::class.simpleName, name, e)
            null
        }
    }
}
