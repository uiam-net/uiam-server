package net.uiam.core.context

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * UIAM 租户上下文
 *
 * 提供线程安全的租户、空间、用户上下文管理。
 * 基于 ThreadLocal 实现，每个请求线程独立的上下文。
 *
 * 核心功能：
 * - 租户 ID 和租户代码管理
 * - 空间 ID 管理
 * - 用户 ID 和用户名管理
 * - 上下文继承和覆盖
 * - 自动资源清理
 * - 系统租户判断
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
object RequestContext {

    /**
     * 系统租户 ID 常量
     */
    const val SYSTEM_TENANT_ID = "system"

    /**
     * 系统租户代码常量
     */
    const val SYSTEM_TENANT_CODE = "system"

    /**
     * ThreadLocal 上下文存储
     */
    private val CONTEXT = ThreadLocal<Context>()

    /**
     * 内部上下文数据类
     */
    data class Context(
        var tenantId: Long? = null,
        var tenantCode: String = "",
        var spaceId: Long? = null,
        var spaceTier: String? = null,
        var spaceCode: String? = null,
        var userId: Long? = null,
        var username: String = "",
        var attributes: MutableMap<String, Any> = mutableMapOf()
    )

    // ========== 租户管理 ==========

    /**
     * 获取当前租户 ID
     *
     * @return 租户 ID，如果未设置则返回 null
     */
    fun getTenantId(): Long? = getContext().tenantId

    /**
     * 获取当前租户 ID，如果未设置则抛出异常
     *
     * @return 租户 ID
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`tenant_context_required`（401）
     */
    fun requireTenantId(): Long {
        return getContext().tenantId
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "租户上下文缺失")
    }

    /**
     * 获取当前租户代码
     *
     * @return 租户代码，如果未设置则返回空字符串
     */
    fun getTenantCode(): String = getContext().tenantCode

    /**
     * 获取当前租户代码，如果未设置则抛出异常
     *
     * @return 租户代码
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`tenant_context_required`（401）
     */
    fun requireTenantCode(): String {
        val code = getContext().tenantCode
        return code.ifBlank {
            throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "租户上下文缺失")
        }
    }

    /**
     * 设置租户信息
     *
     * @param tenantId 租户 ID
     * @param tenantCode 租户代码
     */
    fun setTenant(tenantId: Long, tenantCode: String) {
        val context = getContext()
        context.tenantId = tenantId
        context.tenantCode = tenantCode
    }

    /**
     * 设置租户信息（仅 ID）
     *
     * @param tenantId 租户 ID
     */
    fun setTenantId(tenantId: Long) {
        getContext().tenantId = tenantId
    }

    /**
     * 设置租户代码
     *
     * @param tenantCode 租户代码
     */
    fun setTenantCode(tenantCode: String) {
        getContext().tenantCode = tenantCode
    }

    /**
     * 检查租户上下文是否存在
     *
     * @return true 如果租户 ID 和租户代码都已设置
     */
    fun hasTenant(): Boolean {
        val context = getContext()
        return context.tenantId != null && context.tenantCode.isNotBlank()
    }

    /**
     * 判断当前是否是系统租户
     *
     * 系统租户是特殊租户，用于平台管理员。
     * 系统租户的用户可以管理所有租户，拥有平台级权限。
     *
     * @return true 如果当前租户代码是 'system'
     */
    fun isSystemTenant(): Boolean {
        return getContext().tenantCode == SYSTEM_TENANT_CODE
    }

    /**
     * 判断当前用户是否是系统管理员
     *
     * 系统管理员需要同时满足：
     * 1. 属于系统租户 (tenantCode = 'system')
     * 2. 已登录
     *
     * @return true 如果当前用户是系统管理员
     */
    fun isSystemAdmin(): Boolean {
        return isSystemTenant() && isAuthenticated()
    }

    /**
     * 要求系统管理员权限
     *
     * 如果当前用户不是系统管理员，抛出异常。
     *
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`access_denied`（403）
     */
    fun requireSystemAdmin() {
        throwError(should = !isSystemAdmin(), errorCode = ErrorCodeEnum.ACCESS_DENIED, "需要系统管理员权限")
    }

    /**
     * 要求系统租户上下文
     *
     * 如果当前不在系统租户上下文中，抛出异常。
     *
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`access_denied`（403）
     */
    fun requireSystemTenant() {
        throwError(should = !isSystemTenant(), errorCode = ErrorCodeEnum.ACCESS_DENIED, "需要系统租户上下文")
    }

    // ========== 空间管理 ==========

    /**
     * 获取当前空间 ID
     *
     * @return 空间 ID，如果未设置则返回 null
     */
    fun getSpaceId(): Long? = getContext().spaceId

    /**
     * 获取当前空间 ID，如果未设置则抛出异常
     *
     * @return 空间 ID
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`invalid_parameter`（400）
     */
    fun requireSpaceId(): Long {
        return getContext().spaceId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")
    }

    /**
     * 设置空间 ID
     *
     * @param spaceId 空间 ID
     */
    fun setSpaceId(spaceId: Long?) {
        getContext().spaceId = spaceId
    }

    /**
     * 设置空间完整信息
     *
     * @param spaceId 空间 ID
     * @param spaceTier 空间分级（system/tenant/workspace/resource）
     * @param spaceCode 空间代码
     */
    fun setSpace(spaceId: Long, spaceTier: String?, spaceCode: String?) {
        val context = getContext()
        context.spaceId = spaceId
        context.spaceTier = spaceTier
        context.spaceCode = spaceCode
    }

    /**
     * 获取当前空间分级
     *
     * @return 空间分级，如果未设置则返回 null
     */
    fun getSpaceTier(): String? = getContext().spaceTier

    /**
     * 获取当前空间代码
     *
     * @return 空间代码，如果未设置则返回 null
     */
    fun getSpaceCode(): String? = getContext().spaceCode

    /**
     * 检查空间上下文是否存在
     *
     * @return true 如果空间 ID 已设置
     */
    fun hasSpace(): Boolean {
        return getContext().spaceId != null
    }

    /**
     * 清除空间上下文（保留租户和用户信息）
     */
    fun clearSpace() {
        val context = getContext()
        context.spaceId = null
        context.spaceTier = null
        context.spaceCode = null
    }

    // ========== 用户管理 ==========

    /**
     * 获取当前用户 ID
     *
     * @return 用户 ID，如果未设置则返回 null
     */
    fun getUserId(): Long? = getContext().userId

    /**
     * 获取当前用户 ID，如果未设置则抛出异常
     *
     * @return 用户 ID
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`authentication_failed`（401）
     */
    fun requireUserId(): Long {
        return getContext().userId
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "用户未认证")
    }

    /**
     * 获取当前用户名
     *
     * @return 用户名，如果未设置则返回空字符串
     */
    fun getUsername(): String = getContext().username

    /**
     * 获取当前用户名，如果未设置则抛出异常
     *
     * @return 用户名
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException code=`authentication_failed`（401）
     */
    fun requireUsername(): String {
        val username = getContext().username
        return if (username.isNotBlank()) {
            username
        } else {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "用户未认证")
        }
    }

    /**
     * 设置用户信息
     *
     * @param userId 用户 ID
     * @param username 用户名
     */
    fun setUser(userId: Long, username: String) {
        val context = getContext()
        context.userId = userId
        context.username = username
    }

    /**
     * 设置用户 ID
     *
     * @param userId 用户 ID
     */
    fun setUserId(userId: Long) {
        getContext().userId = userId
    }

    /**
     * 设置用户名
     *
     * @param username 用户名
     */
    fun setUsername(username: String) {
        getContext().username = username
    }

    /**
     * 检查用户是否已认证
     *
     * @return true 如果用户 ID 已设置
     */
    fun isAuthenticated(): Boolean {
        return getContext().userId != null
    }

    // ========== 自定义属性 ==========

    /**
     * 租户过滤器 bypass 属性键。
     *
     * 当该属性为 `true` 时，查询层校验器（jOOQ VisitListener）会跳过 tenant 谓词检查。
     * 用于系统初始化、跨租户 backoffice、迁移脚本等**显式**需要绕过隔离的场景。
     *
     * 优先使用 runAsSystem / runWithoutTenantFilter 而非直接操作此键——
     * 前者保证 ThreadLocal 在 finally 中恢复，避免跨请求泄漏。
     *
     * @see net.uiam.core.context.runAsSystem
     * @see net.uiam.core.context.runWithoutTenantFilter
     */
    const val KEY_BYPASS_TENANT_FILTER = "bypassTenantFilter"

    /**
     * 当前请求是否处于"跳过租户过滤"状态。
     *
     * 三种情况返回 true：
     * 1. 当前是系统租户（tenantCode == "system"，由 sysv1 路径自动设置）
     * 2. 显式设置了 KEY_BYPASS_TENANT_FILTER = true（通过 runWithoutTenantFilter）
     * 3. 当前线程无 RequestContext（bootstrap、SystemInitService、迁移脚本等）
     *
     * 第 3 种是 bootstrap 场景的必要豁免，但 VisitListener 在该情况下会记录 warn
     * 日志，防止业务代码意外在无上下文时查询租户表。
     */
    fun isTenantFilterBypassed(): Boolean {
        val ctx = CONTEXT.get() ?: return true
        return ctx.tenantCode == SYSTEM_TENANT_CODE ||
            ctx.attributes[KEY_BYPASS_TENANT_FILTER] == true
    }

    /**
     * 设置自定义属性
     *
     * @param key 属性键
     * @param value 属性值（null 表示删除）
     */
    fun setAttribute(key: String, value: Any?) {
        val context = getContext()
        if (value != null) {
            context.attributes[key] = value
        } else {
            context.attributes.remove(key)
        }
    }

    /**
     * 获取自定义属性
     *
     * @param key 属性键
     * @return 属性值，如果不存在则返回 null
     */
    fun <T : Any> getAttribute(key: String): T? {
        @Suppress("UNCHECKED_CAST")
        return getContext().attributes[key] as? T
    }

    /**
     * 获取自定义属性，带类型安全
     *
     * @param clazz 期望的类型
     * @param key 属性键
     * @return 属性值，如果不存在或类型不匹配则返回 null
     */
    fun <T : Any> getAttribute(clazz: Class<T>, key: String): T? {
        val value = getContext().attributes[key]
        return if (clazz.isInstance(value)) {
            @Suppress("UNCHECKED_CAST")
            value as T
        } else {
            null
        }
    }

    /**
     * 获取自定义属性，如果不存在则返回默认值
     *
     * @param key 属性键
     * @param defaultValue 默认值
     * @return 属性值或默认值
     */
    fun <T : Any> getAttributeOrDefault(key: String, defaultValue: T): T {
        @Suppress("UNCHECKED_CAST")
        return getContext().attributes[key] as? T ?: defaultValue
    }

    /**
     * 检查属性是否存在
     *
     * @param key 属性键
     * @return true 如果属性存在
     */
    fun hasAttribute(key: String): Boolean {
        return getContext().attributes.containsKey(key)
    }

    /**
     * 移除自定义属性
     *
     * @param key 属性键
     */
    fun removeAttribute(key: String) {
        getContext().attributes.remove(key)
    }

    /**
     * 获取所有自定义属性
     *
     * @return 属性 Map（只读视图）
     */
    fun getAttributes(): Map<String, Any> {
        return getContext().attributes.toMap()
    }

    // ========== 上下文管理 ==========

    /**
     * 获取当前线程的上下文
     *
     * @return 上下文对象，如果不存在则创建新的
     */
    private fun getContext(): Context {
        return CONTEXT.get() ?: createAndSetContext()
    }

    /**
     * 创建并设置新的上下文
     *
     * @return 新创建的上下文
     */
    private fun createAndSetContext(): Context {
        val context = Context()
        CONTEXT.set(context)
        return context
    }

    /**
     * 设置完整的上下文
     *
     * @param context 上下文对象
     */
    fun set(context: Context) {
        CONTEXT.set(context)
    }

    /**
     * 设置完整的上下文（从另一个 RequestContext 复制）
     *
     * @param other 另一个上下文
     */
    fun setFrom(other: Context) {
        val context = Context(
            tenantId = other.tenantId,
            tenantCode = other.tenantCode,
            spaceId = other.spaceId,
            spaceTier = other.spaceTier,
            spaceCode = other.spaceCode,
            userId = other.userId,
            username = other.username,
            attributes = other.attributes.toMutableMap()
        )
        CONTEXT.set(context)
    }

    /**
     * 清除当前线程的上下文
     *
     * 注意：应该在请求结束时调用，避免 ThreadLocal 内存泄漏
     */
    fun clear() {
        CONTEXT.remove()
    }

    /**
     * 获取当前上下文的快照（不可变副本）
     *
     * @return 上下文快照
     */
    fun getSnapshot(): Context {
        val context = getContext()
        return Context(
            tenantId = context.tenantId,
            tenantCode = context.tenantCode,
            spaceId = context.spaceId,
            spaceTier = context.spaceTier,
            spaceCode = context.spaceCode,
            userId = context.userId,
            username = context.username,
            attributes = context.attributes.toMap().toMutableMap()
        )
    }

    /**
     * 从快照恢复上下文
     *
     * @param snapshot 上下文快照
     */
    fun restoreFrom(snapshot: Context) {
        CONTEXT.set(
            Context(
                tenantId = snapshot.tenantId,
                tenantCode = snapshot.tenantCode,
                spaceId = snapshot.spaceId,
                spaceTier = snapshot.spaceTier,
                spaceCode = snapshot.spaceCode,
                userId = snapshot.userId,
                username = snapshot.username,
                attributes = snapshot.attributes.toMutableMap()
            )
        )
    }

    // ========== 便捷方法 ==========

    /**
     * 检查是否有完整的上下文（租户 + 用户）
     *
     * @return true 如果租户和用户信息都已设置
     */
    fun hasCompleteContext(): Boolean {
        val context = getContext()
        return context.tenantId != null
                && context.tenantCode.isNotBlank()
                && context.userId != null
                && context.username.isNotBlank()
    }

    /**
     * 获取上下文摘要信息（用于日志）
     *
     * @return 上下文摘要字符串
     */
    fun getSummary(): String {
        val context = getContext()
        return buildString {
            append("RequestContext[")
            append("tenantId=${context.tenantId}, ")
            append("tenantCode='${context.tenantCode}', ")
            append("spaceId=${context.spaceId}, ")
            append("userId=${context.userId}, ")
            append("username='${context.username}'")
            append("]")
        }
    }
}
