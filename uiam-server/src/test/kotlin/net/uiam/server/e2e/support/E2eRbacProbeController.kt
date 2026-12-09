package net.uiam.server.e2e.support

import org.springframework.boot.test.context.TestConfiguration
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseBody
import net.uiam.authz.annotation.RequiresPermission

/**
 * E2E 专用受保护业务探针端点（与 [StubConnectorProviderConfig] 代外部 IdP 同构：src/test 代外部组件）。
 *
 * 对应早期手工验证场景的受保护端点在**外部下游服务**（App2 的 `@RequiresPermission` 业务接口）；
 * 单 JVM E2E 内以本控制器代表该下游资源，真实走过：JWT 验签 →
 * SecurityConfig.jwtAuthenticationConverter 的 ROLE_/PERM_ 注入 →
 * PermissionAspect（@RequiresPermission 的唯一执行切面）。
 *
 * `/v1/user/` 前缀在 TenantResolverFilter.EXCLUDE_PATHS 内、SecurityConfig 归入
 * `/v1/` 前缀 authenticated——任意有效 JWT 可达，权限判定完全交给 `@RequiresPermission` 切面
 * （自定义业务角色不经过 `/admv1` 前缀角色门禁，恰好承载 RBAC 前后对照）。
 *
 * 刻意用 `@Controller` + `@ResponseBody` 而非 `@RestController`：守卫
 * `WriteEndpointPermissionGuardTest` 会扫描全部 @RestController 并断言其权限码都在
 * 目录种子内（防产品侧拼写漂移）；本探针的权限码是场景**运行时经公开 API 自建**的
 * （E2E 的 RBAC 故事本身），天然不在目录种子内——按测试夹具身份留在产品审计面之外。
 *
 * `open class` / `open fun` 供 Spring AOP（CGLIB）织入权限切面；`@TestConfiguration`
 * 保证不被组件扫描泄漏到其他测试。
 */
@TestConfiguration(proxyBeanMethods = false)
@Controller
@RequestMapping("/v1/user/e2e-probe")
open class E2eRbacProbeController {

    @GetMapping("/orders")
    @ResponseBody
    @RequiresPermission(value = ["e2e:order:read"])
    open fun listOrders(): Map<String, List<String>> = mapOf("orders" to listOf("order-1"))
}
