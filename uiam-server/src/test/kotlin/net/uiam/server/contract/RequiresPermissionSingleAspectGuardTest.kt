package net.uiam.server.contract

import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider
import org.springframework.core.type.filter.AnnotationTypeFilter
import net.uiam.authz.annotation.RequiresPermission

/**
 * `@RequiresPermission` 只能有一个执行切面（R12）。
 *
 * 此前 `PermissionAspect`（DB 权限集 + 超管绕过）与 `PermissionValidationAspect`
 * （JWT PERM_ authorities 快路径 + DB 回退）同时拦截同一注解：每次调用判两遍，
 * 两个切面都没有声明顺序，谁先跑谁定异常类型——同一个「无权限」对外可能是
 * `permission_denied` 也可能是 `access_denied`。两者判定的并集恒等于前者
 * （后者能放行的前者必判），故只保留 `PermissionAspect`，本守卫防再次出现双切面。
 */
class RequiresPermissionSingleAspectGuardTest {

    /** 列出类里绑定 @RequiresPermission 的通知方法名（按入参类型或切点表达式识别） */
    private fun advisesRequiresPermission(clazz: Class<*>): List<String> =
        clazz.declaredMethods.filter { method ->
            val around = method.getAnnotation(Around::class.java) ?: return@filter false
            method.parameterTypes.contains(RequiresPermission::class.java) || around.value.contains("RequiresPermission")
        }.map { it.name }

    @Test
    fun `exactly one aspect advises RequiresPermission`() {
        val scanner = ClassPathScanningCandidateComponentProvider(false).apply {
            addIncludeFilter(AnnotationTypeFilter(Aspect::class.java))
        }
        val advising = scanner.findCandidateComponents("net.uiam")
            .map { Class.forName(it.beanClassName) }
            .map { it.name to advisesRequiresPermission(it) }
            .filter { it.second.isNotEmpty() }

        assertEquals(
            listOf("net.uiam.authz.security.PermissionAspect" to listOf("checkPermission")),
            advising.sortedBy { it.first },
            "绑定 @RequiresPermission 的切面必须唯一且是 PermissionAspect，实际: $advising",
        )
    }
}
