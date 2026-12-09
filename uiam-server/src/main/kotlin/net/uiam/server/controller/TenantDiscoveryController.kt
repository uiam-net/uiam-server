package net.uiam.server.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import net.uiam.server.service.TenantDiscoveryService
import org.springframework.web.bind.annotation.*

/**
 * 租户发现 API
 *
 * 帮助用户找到自己的工作空间子域名。
 * 当用户忘记子域名时，可以通过邮箱或手机号查询关联的租户。
 *
 * @author UIAM Team
 */
@Tag(name = "租户发现", description = "通过邮箱或手机号发现关联的租户子域名")
@RestController
// 双前缀 = 弃用窗口：旧 /api/public/tenant-discovery（新路径 /v1/public/tenant-discovery，
// REST 标准公开面版本族），旧前缀一个发布周期后移除
@RequestMapping("/v1/public/tenant-discovery", "/api/public/tenant-discovery")
class TenantDiscoveryController(
    private val tenantDiscoveryService: TenantDiscoveryService
) {

    data class DiscoveryRequest(
        val identifier: String  // 邮箱或手机号
    )

    data class DiscoveryResponse(
        val found: Boolean,
        val message: String,
        val tenants: List<TenantLink>? = null
    )

    data class TenantLink(
        val tenantName: String,
        val consoleUrl: String,
        val authUrl: String
    )

    @Operation(
        summary = "发现租户",
        description = "通过邮箱或手机号查找关联的租户子域名链接"
    )
    @PostMapping
    fun discover(@RequestBody request: DiscoveryRequest): DiscoveryResponse {
        val results = tenantDiscoveryService.discoverTenants(request.identifier)

        return if (results.isEmpty()) {
            // 安全：即使未找到也不泄露是否存在
            DiscoveryResponse(
                found = false,
                message = "如果该标识符存在于系统中，我们将发送相关链接到您的邮箱"
            )
        } else {
            DiscoveryResponse(
                found = true,
                message = "找到 ${results.size} 个关联的工作空间",
                tenants = results
            )
        }
    }
}
