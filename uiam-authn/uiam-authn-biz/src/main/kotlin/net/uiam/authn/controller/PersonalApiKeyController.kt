package net.uiam.authn.controller

import jakarta.validation.Valid
import io.swagger.v3.oas.annotations.Operation
import org.springframework.http.HttpStatus
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.dto.ApiKeyItemResp
import net.uiam.authn.domain.dto.CreateApiKeyReq
import net.uiam.authn.domain.dto.CreateApiKeyResp
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 用户个人 API Key 管理
 *
 * 两种模式：
 * - roleScope="full"（默认）：Key 挂在用户 membership 下，认证时继承用户全部角色
 * - roleScope="custom"：Key 挂在租户 Service Account 下，认证时使用自定义角色
 *
 * 列表和撤销统一按 createdBy 查询，不区分存储位置。
 */
@RestController
@RequestMapping("/v1/user/apikeys")
class PersonalApiKeyController(
    private val personalApiKeyService: IPersonalApiKeyService,
    private val membershipRepository: MembershipRepository
) {

    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    fun createApiKey(@Valid @RequestBody req: CreateApiKeyReq): CreateApiKeyResp {
        val currentMembershipId = getCurrentMembershipId()
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "缺少租户上下文")

        if (req.usesCustomRoleScope() && req.normalizedSingleRoleId() == null) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "role_id 必须且只能选择一个")
        }

        // 按 roleScope 决定 Key 挂在谁的名下
        val membershipId = if (req.usesCustomRoleScope()) {
            getOrCreateServiceAccount(tenantId)
        } else {
            currentMembershipId
        }

        return personalApiKeyService.createApiKey(membershipId, tenantId, req, currentMembershipId)
    }

    @GetMapping
    @Operation(
        summary = "查询当前用户的 API Key 列表",
        description = "DB 侧分页。标准参数：filter(RSQL)/sort/page/size；" +
            "q 不支持——name 存于 secret_metadata JSON 内容，无跨方言一致的 JSON 检索方案；" +
            "current 为兼容旧分页参数，与标准参数合并而非互斥"
    )
    fun listApiKeys(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) current: Long?
    ): PageResult<ApiKeyItemResp> {
        // 本资源无 keyword 能力（name 在 JSON 内容里），q 显式拒绝而非静默忽略
        if (!q.isNullOrBlank()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "该资源不支持 q 关键词检索（name 存于凭证元数据 JSON 内容）")
        }
        val currentMembershipId = getCurrentMembershipId()
        return personalApiKeyService.pageApiKeysByFilter(
            createdBy = currentMembershipId,
            filter = filter,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: current),
            pageSize = PageRequests.clampSize(size)
        )
    }

    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    fun revokeApiKey(@PathVariable id: String) {
        val currentMembershipId = getCurrentMembershipId()
        personalApiKeyService.revokeApiKey(id, currentMembershipId)
    }

    private fun getCurrentMembershipId(): Long {
        val auth = SecurityContextHolder.getContext().authentication
        if (auth is org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken) {
            val membershipId = auth.token.claims["membership_id"]?.toString()?.toLongOrNull()
            if (membershipId != null) return membershipId
            val userId = auth.token.claims["user_id"]?.toString()?.toLongOrNull()
            if (userId != null) return userId
        }
        return auth?.name?.toLongOrNull()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未认证")
    }

    /**
     * 查找或创建租户的 Service Account membership
     *
     * 仅在 roleScope="custom" 时调用，按需创建。
     */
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
