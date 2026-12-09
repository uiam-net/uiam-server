package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.BindAuthzModelReq
import net.uiam.authz.domain.resp.AuthzModelBindingPreviewResp
import net.uiam.authz.domain.resp.AuthzModelBindingResp
import net.uiam.authz.service.IAuthzModelBindingService
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum

/**
 * 管理端 - 空间授权模型绑定 Controller（多模型权限系统）
 *
 * 路径前缀：/admv1/spaces/{spaceUuid}/authz-model
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Tag(name = "🔗 授权模型绑定", description = "空间绑定授权模型（rbac/abac/acl）")
@RestController("authzModelBindingController")
@RequestMapping("/admv1/spaces/{spaceUuid}/authz-model")
class AuthzModelBindingController(
    private val bindingService: IAuthzModelBindingService,
) {

    @Operation(summary = "查询空间生效的授权模型")
    @GetMapping
    @Audited(module = "授权模型绑定", action = AuditActionEnum.READ)
    fun get(
        @Parameter(description = "空间 uuid") @PathVariable spaceUuid: String,
    ): AuthzModelBindingResp {
        return bindingService.get(spaceUuid)
    }

    @Operation(summary = "绑定空间授权模型（覆盖式，级联失效缓存）")
    @PutMapping
    @Audited(module = "授权模型绑定", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["space:update"], type = "api")
    fun bind(
        @Parameter(description = "空间 uuid") @PathVariable spaceUuid: String,
        @Valid @RequestBody req: BindAuthzModelReq,
    ): AuthzModelBindingResp {
        return bindingService.bind(spaceUuid, req)
    }

    @Operation(summary = "模型切换预检（dry-run：就绪度与语义变化提示，不落库）")
    @PostMapping("/preview")
    @Audited(module = "授权模型绑定", action = AuditActionEnum.READ)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun preview(
        @Parameter(description = "空间 uuid") @PathVariable spaceUuid: String,
        @Valid @RequestBody req: BindAuthzModelReq,
    ): AuthzModelBindingPreviewResp {
        return bindingService.preview(spaceUuid, req)
    }
}
