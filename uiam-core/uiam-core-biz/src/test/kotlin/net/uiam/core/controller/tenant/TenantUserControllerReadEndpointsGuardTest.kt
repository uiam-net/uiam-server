package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.web.bind.annotation.GetMapping
import net.uiam.authz.annotation.RequiresPermission
import java.lang.reflect.Method

/**
 * R12a：/admv1 前缀的过滤链规则放行 space_admin（管理自己空间的资源），租户级读接口若不带
 * 权限码门禁，space_admin 就能读到整个租户的数据（`GET /admv1/users` 曾可直接列出全租户用户）。
 *
 * [TenantUserController] 是「租户管理员跨空间」口径，全部读接口必须带 `tenant:user:list`
 * （与同控制器既有的 by-phone / offboarding-checklist / tag-suggestions 一致）；空间侧读接口在
 * `/admv1/spaces/{spaceId}/users`，不在此列。
 */
class TenantUserControllerReadEndpointsGuardTest {

    private fun isReadEndpoint(method: Method): Boolean = method.getAnnotation(GetMapping::class.java) != null

    private fun requiredCodes(method: Method): Set<String> =
        method.getAnnotation(RequiresPermission::class.java)?.value?.toSet().orEmpty()

    @Test
    fun `every read endpoint of the tenant user controller requires tenant user list`() {
        val unguarded = TenantUserController::class.java.declaredMethods
            .filter(::isReadEndpoint)
            .filterNot { "tenant:user:list" in requiredCodes(it) }

        assertTrue(
            unguarded.isEmpty(),
            "缺 @RequiresPermission(\"tenant:user:list\") 的读接口: ${unguarded.map { it.name }}",
        )
    }

    @Test
    fun `the guard sees the read endpoints`() {
        val readEndpoints = TenantUserController::class.java.declaredMethods.filter(::isReadEndpoint)

        assertTrue(readEndpoints.size >= 5, "守卫空转：只找到 ${readEndpoints.size} 个读接口")
    }
}
