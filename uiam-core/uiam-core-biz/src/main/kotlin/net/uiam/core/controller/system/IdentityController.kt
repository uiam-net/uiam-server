package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.req.IdentityCreateReq
import net.uiam.core.domain.resp.IdentityResp
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IIdentityBaseService
import jakarta.validation.Valid

/**
 * 身份管理 Controller
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
@Tag(name = "👤 身份管理", description = "身份管理")
@RestController
@RequestMapping("/sysv1/identities")
class IdentityController(
    private val identityService: IIdentityBaseService
) : BaseController() {

    @Operation(summary = "获取 Identity 详情")
    @GetMapping("/{id}")
    fun getIdentity(@PathVariable("id") id: String): IdentityResp {
        return identityService.getByUuid(id)
            ?: throw NoSuchElementException("Identity 不存在: $id")
    }

    @Operation(summary = "创建 Identity")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["system:identity:create"])
    fun createIdentity(@Valid @RequestBody request: IdentityCreateReq): IdentityResp {
        return identityService.create(request)
    }

    @Operation(summary = "更新 Identity 信息")
    @PutMapping("/{id}")
    @RequiresPermission(value = ["system:identity:update"])
    fun updateIdentity(
        @PathVariable("id") id: String,
        @RequestBody body: Map<String, String?>
    ): IdentityResp {
        return identityService.updateByUuid(
            uuid = id,
            name = body["name"],
            displayName = body["displayName"],
            primaryEmail = body["primaryEmail"],
            primaryPhone = body["primaryPhone"]
        )
    }

    @Operation(summary = "禁用 Identity（级联禁用个人类型账号）", description = "停用型删除：返回 200 + 禁用后的对象")
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["system:identity:delete"])
    fun disableIdentity(@PathVariable("id") id: String): IdentityResp {
        identityService.disableByUuid(id)
        return identityService.getByUuid(id)
            ?: throw NoSuchElementException("Identity 不存在: $id")
    }

    @Operation(summary = "获取 Identity 关联的所有 Memberships")
    @GetMapping("/{id}/memberships")
    fun listMemberships(@PathVariable("id") id: String): PageResult<MembershipResp> {
        return (identityService.listMembershipsByUuid(id)).toPageAll()
    }
}
