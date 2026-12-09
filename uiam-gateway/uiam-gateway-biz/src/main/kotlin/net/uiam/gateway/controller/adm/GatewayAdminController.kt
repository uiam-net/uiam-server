package net.uiam.gateway.controller.adm

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.gateway.GatewayAdapterRegistry
import net.uiam.gateway.api.GatewayAdapter
import net.uiam.gateway.domain.GenerateGatewayConfigReq
import net.uiam.gateway.domain.GatewayAdapterResp
import net.uiam.gateway.domain.GatewayConfigResp
import net.uiam.gateway.domain.toModel
import net.uiam.gateway.domain.toResp
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 管理端 - 网关适配器。
 *
 * 路径前缀：/admv1/gateway-adapters（沿用既有 /admv1 前缀的租户管理员门禁，SecurityConfig 零改动）。
 * 生成是纯函数、不落库（spec §5）：路由拓扑归网关管，UIAM 只供决策——失败时天然无"半成品配置"，
 * 无需就地 fail-closed 兜底。
 *
 * 错误契约（R6/R7 统一出口，problem+json 唯一错误形态；本控制器不再就地拼错误体）：
 * - 未知适配器 id → throwError(RESOURCE_NOT_FOUND)，404 `resource_not_found`；
 * - 适配器（uiam-gateway-higress）是零依赖纯函数，前置条件失败以 IAE 表达（路由名重复、
 *   decisionEndpointUrl 缺 host）→ 控制器翻译成 400 `validation_error`；
 * - 其余非预期失败一律冒泡到统一出口（500 `internal`，内部文案不进响应体）。
 */
@Tag(name = "🕸️ 网关适配器", description = "网关适配器元数据与配置产物生成")
@RestController
@RequestMapping("/admv1/gateway-adapters")
class GatewayAdminController(
    private val registry: GatewayAdapterRegistry,
) {

    @GetMapping
    fun list(): PageResult<GatewayAdapterResp> = registry.list().map {
        GatewayAdapterResp(it.id, it.displayName, it.version, it.capabilities().map { c -> c.name }.sorted())
    }.toPageAll()

    @PostMapping("/{id}/generate-config")
    @RequiresPermission(value = ["tenant:gateway_adapter:manage"])
    fun generateConfig(
        @PathVariable id: String,
        @Valid @RequestBody req: GenerateGatewayConfigReq
    ): ResponseEntity<*> {
        val adapter: GatewayAdapter = registry.get(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "网关适配器不存在")
        val result = try {
            adapter.generateConfig(req.toModel())
        } catch (e: IllegalArgumentException) {
            // 适配器（uiam-gateway-higress）是零依赖纯函数，前置条件失败以 IAE 表达（路由名重复、decisionEndpointUrl 缺 host）；
            // 在管理 API 边界翻译成请求字段校验失败
            throwError(ErrorCodeEnum.VALIDATION_ERROR, e.message ?: "配置生成参数非法")
        }
        return ResponseEntity.ok(result.toResp())
    }
}
