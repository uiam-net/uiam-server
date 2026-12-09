package net.uiam.authn.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.dto.ApiKeyItemResp
import net.uiam.authn.domain.dto.CreateApiKeyReq
import net.uiam.authn.domain.dto.CreateApiKeyResp
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository

/**
 * 管理员管理指定用户的 API Key
 *
 * 管理员查看/创建/撤销指定用户的 Personal API Key。
 * 创建时按 roleScope 决定挂在用户还是 SA 下。
 */
@Tag(name = "🔑 用户 API Key 管理", description = "管理员查看/创建/撤销指定用户的 Personal API Key")
@RestController
@RequestMapping("/admv1/users/{membershipId}/api-keys")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
class UserApiKeyAdminController(
    private val personalApiKeyService: IPersonalApiKeyService,
    private val membershipRepository: MembershipRepository
) {

    @Operation(summary = "列出用户的 API Key", description = "管理员查看指定用户的所有 Personal API Key")
    @GetMapping
    fun listUserApiKeys(@PathVariable membershipId: String): PageResult<ApiKeyItemResp> {
        val tenantId = UserContext.requireTenantId()
        val membershipInternalId = requireMembershipInternalId(membershipId, tenantId)
        // 按 createdBy=目标用户 查询，覆盖该用户创建的全部 Key
        return (personalApiKeyService.listApiKeys(membershipInternalId, tenantId)).toPageAll()
    }

    @Operation(summary = "为用户创建 API Key", description = "管理员代用户创建 Personal API Key")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:user:update"])
    fun createUserApiKey(
        @PathVariable membershipId: String,
        @Valid @RequestBody req: CreateApiKeyReq
    ): CreateApiKeyResp {
        val tenantId = UserContext.requireTenantId()
        val adminMembershipId = RequestContext.getUserId()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "管理员身份未识别")
        val membershipInternalId = requireMembershipInternalId(membershipId, tenantId)

        if (req.usesCustomRoleScope() && req.normalizedSingleRoleId() == null) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "role_id 必须且只能选择一个")
        }

        // 按 roleScope 决定 Key 挂在谁的名下
        val targetMembershipId = if (req.usesCustomRoleScope()) {
            getOrCreateServiceAccount(tenantId)
        } else {
            membershipInternalId
        }

        // createdBy 记录管理员（区分管理员代建和用户自建）
        return personalApiKeyService.createApiKey(targetMembershipId, tenantId, req, adminMembershipId)
    }

    @Operation(summary = "撤销用户的 API Key", description = "管理员撤销指定用户的某个 API Key")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:update"])
    fun revokeUserApiKey(
        @PathVariable membershipId: String,
        @PathVariable id: String
    ): Map<String, String> {
        val tenantId = UserContext.requireTenantId()
        requireMembershipInternalId(membershipId, tenantId)
        // createdBy=null 跳过 creator 校验（管理员可撤销任意 Key）
        personalApiKeyService.revokeApiKey(id, null)
        return mapOf("message" to "API Key 已撤销")
    }

    private fun requireMembershipInternalId(membershipId: String, tenantId: Long): Long {
        val membership = membershipRepository.findMembershipByUuid(membershipId)
            ?: throwError(ErrorCodeEnum.USER_NOT_FOUND, "用户不存在: $membershipId")
        if (membership.tenantId != tenantId) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户不属于当前租户: $membershipId")
        }
        return membership.id ?: throwError(ErrorCodeEnum.USER_NOT_FOUND, "用户内部ID不存在: $membershipId")
    }

    private fun getOrCreateServiceAccount(tenantId: Long): Long {
        val serviceAccountUsername = "sa-$tenantId"
        val sa = membershipRepository.findMembershipByTenantAndUsername(tenantId, serviceAccountUsername)
        if (sa != null && sa.memberType == MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT && sa.spaceId == 0L) return sa.id!!

        val now = java.time.OffsetDateTime.now()
        val newSa = MembershipEntity(
            tenantId = tenantId,
            spaceId = 0L,
            username = serviceAccountUsername,
            displayName = "Service Account",
            memberType = MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false,
            createdAt = now,
            updatedAt = now
        )
        membershipRepository.insertMembership(newSa)
        return newSa.id!!
    }
}
