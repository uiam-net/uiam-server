package net.uiam.core.controller.tenant

import net.uiam.core.controller.BaseController
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.QuotaUsageResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.space.ISpaceQuotaService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*

/**
 * 租户管理员 - 配额管理 Controller
 *
 * 提供租户配额查询功能
 *
 * @author UIAM Team
 */
@Tag(name = "📊 配额管理", description = "租户配额使用情况查询")
@RestController
@RequestMapping("/admv1/quota")
class QuotaController(
    private val spaceQuotaService: ISpaceQuotaService
) : BaseController() {

    /**
     * 获取当前租户配额使用情况
     *
     * GET /admv1/quota/usage
     */
    @GetMapping("/usage")
    @Operation(summary = "查询配额使用情况", description = "获取当前租户的空间和用户配额使用情况")
    fun getQuotaUsage(): QuotaUsageResp {
        val tenantId = requireCurrentTenantId()
        return spaceQuotaService.getQuotaUsage(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"))
    }
}
