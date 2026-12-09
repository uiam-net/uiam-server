package net.uiam.authn.controller.user

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.entity.OneTimeTokenEntity
import net.uiam.authn.service.impl.OneTimeTokenResult
import net.uiam.authn.service.impl.OneTimeTokenServiceImpl
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.repository.IdentityRepository
import java.time.OffsetDateTime

/**
 * Magic Link / 一次性令牌 Controller
 *
 * 路由：
 * - /v1/magic-link —— 用户自助：发起 magic link 登录
 * - /v1/magic-link/verify —— 校验令牌（验证通过后由前端完成登录）
 * - /admv1/one-time-tokens —— 管理端：令牌查询/撤销
 *
 * @author UIAM Team
 */
@Tag(name = "🔗 Magic Link / 一次性令牌", description = "无密码登录与一次性令牌")
@RestController
class MagicLinkController(
    private val service: OneTimeTokenServiceImpl,
    private val identityRepository: IdentityRepository,
) {

    @Operation(summary = "发起 Magic Link 登录（生成令牌，下发邮件由通知模块负责）")
    @PostMapping("/v1/magic-link/request")
    fun requestMagicLink(
        @RequestParam email: String,
        @RequestParam(required = false) contextJson: String?
    ): MagicLinkRequestResp {
        val result = service.create(
            purpose = "magic_link",
            contact = email,
            identityId = null,
            contextJson = contextJson
        )
        // 注意：plainToken 仅此一次返回。生产环境应直接在此触发邮件发送，
        // 不应将 plainToken 返回给前端。本接口为管理/测试便利返回，部署时需配合通知模块。
        return MagicLinkRequestResp(
            uuid = result.uuid,
            expiresAt = result.expiresAt,
            // 调试开关：生产环境去掉 token 字段
            token = result.plainToken
        )
    }

    @Operation(summary = "校验 Magic Link 令牌（消费并返回身份信息）")
    @PostMapping("/v1/magic-link/verify")
    fun verify(
        @RequestParam token: String,
        httpRequest: HttpServletRequest
    ): MagicLinkVerifyResp {
        val entity = service.consume(
            plainToken = token,
            purpose = "magic_link",
            consumedIp = getClientIp(httpRequest),
            userAgent = httpRequest.getHeader("User-Agent")
        )
        return MagicLinkVerifyResp(
            success = true,
            identityId = resolveIdentityUuid(entity.identityId),
            contact = entity.contact,
            context = entity.context
        )
    }

    // ============================ 管理端 ============================

    @Operation(summary = "令牌详情（按 UUID）")
    @GetMapping("/admv1/one-time-tokens/{uuid}")
    fun get(@PathVariable uuid: String): OneTimeTokenResp {
        val entity = service.findByUuid(uuid)
        return entity.toResp(resolveIdentityUuid(entity.identityId))
    }

    @Operation(summary = "撤销令牌")
    @PostMapping("/admv1/one-time-tokens/{uuid}/revoke")
    @RequiresPermission(value = ["tenant:one_time_token:manage"])
    fun revoke(@PathVariable uuid: String): Map<String, Any> {
        val affected = service.revoke(uuid)
        return mapOf("success" to true, "affected" to affected)
    }

    @Operation(summary = "清理过期令牌（定时任务手动触发）")
    @PostMapping("/admv1/one-time-tokens/sweep-expired")
    @RequiresPermission(value = ["tenant:one_time_token:manage"])
    fun sweep(): Map<String, Any> {
        val swept = service.sweepExpired()
        return mapOf("success" to true, "swept" to swept)
    }

    private fun getClientIp(request: HttpServletRequest): String {
        val forwarded = request.getHeader("X-Forwarded-For")
        if (!forwarded.isNullOrBlank()) return forwarded.split(",")[0].trim()
        return request.getHeader("X-Real-IP") ?: request.remoteAddr
    }

    /** 内部 identity id → 对外 uuid（authn 会话流程的身份回显，会话流程身份回显约定）。 */
    private fun resolveIdentityUuid(identityId: Long?): String? =
        identityId?.let { identityRepository.findIdentityById(it)?.uuid }
}

data class MagicLinkRequestResp(
    val uuid: String,
    val expiresAt: OffsetDateTime,
    /** 调试用：明文令牌。生产环境应改为通过通知模块直接发邮件，不返回此字段 */
    val token: String
)

data class MagicLinkVerifyResp(
    val success: Boolean,
    val identityId: String?,
    val contact: String?,
    val context: String?
)

data class OneTimeTokenResp(
    val uuid: String,
    val purpose: String,
    val contact: String?,
    val identityId: String?,
    val status: String,
    val expiresAt: OffsetDateTime?,
    val consumedAt: OffsetDateTime?,
    val consumedIp: String?,
    val createdAt: OffsetDateTime?
)

fun OneTimeTokenEntity.toResp(identityUuid: String?): OneTimeTokenResp = OneTimeTokenResp(
    uuid = uuid!!,
    purpose = purpose,
    contact = contact,
    identityId = identityUuid,
    status = status,
    expiresAt = expiresAt,
    consumedAt = consumedAt,
    consumedIp = consumedIp,
    createdAt = createdAt
)
