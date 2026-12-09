package net.uiam.authn.flow.stage

import java.time.LocalDateTime
import org.springframework.stereotype.Component
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.TenantCandidate
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.system.ITenantBaseService

/**
 * IDENTIFICATION stage 执行器（task-9）。
 *
 * 复用 [CrossTenantCredentialDiscovery]（IdentityLoginServiceImpl.loginAcrossTenants 的
 * 抽取件）：按 identifier 跨租户发现候选并批量验密；当会话已锁定租户或请求显式指定
 * `tenant_code` 时，下推 `tenantIdFilter` 锁定候选范围。
 *
 * 三分支对齐既有跨租户登录语义：
 * - 0 命中 → INVALID_CREDENTIALS（组件抛错自然上抛；组件静默返回空时由本执行器
 *   补齐同口径抛错——账号不存在与密码不匹配统一文案，防账号枚举）。锁定检查与
 *   失败计数是编排职责，留在引擎（task-10）；
 * - 1 命中 → PASSWORD_PASSED + 识别 id（本系统登录面服务——MFA 验码 / 签发
 *   token——的 user id 口径即 membership 内部 id，见 IdentityLoginServiceImpl.performLogin）；
 * - ≥2 命中 → 不发证据（多命中进选择态），tenantCandidates 交引擎存会话。
 */
@Component
open class IdentificationStageExecutor(
    private val discovery: CrossTenantCredentialDiscovery,
    private val tenantService: ITenantBaseService? = null,
) : AuthnStageExecutor {

    override fun stageType() = StageTypeEnum.IDENTIFICATION

    override fun execute(state: FlowSessionState, stage: AuthnStageEntity, req: StageExecuteReq): StageExecutionResult {
        val identifier = req.identifier ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "缺少登录标识")
        val password = req.password ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "缺少密码")

        val tenantIdFilter = state.lockedTenantInternalId
            ?: req.tenantCode?.trim()?.takeIf { it.isNotEmpty() }?.let { activeTenantIdByCode(it) }

        val verified = if (tenantIdFilter != null) {
            discovery.discover(identifier, password, tenantIdFilter).verified
        } else {
            discovery.discover(identifier, password).verified
        }
        if (verified.isEmpty()) {
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
        }

        if (verified.size == 1) {
            val membershipInternalId = verified.single().second.id
                ?: throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
            return StageExecutionResult(
                evidence = setOf(AuthnEvidenceEnum.PASSWORD_PASSED),
                identifiedMembershipInternalId = membershipInternalId,
                identifiedUserInternalId = membershipInternalId,
            )
        }

        return StageExecutionResult(
            tenantCandidates = verified.map { (tenant, membership) ->
                TenantCandidate(
                    code = tenant.code.orEmpty(),
                    name = tenant.name.orEmpty(),
                    // 与单命中路径同口径：缺内部 id 按凭据无效抛错（既有文案），不以 0L 静默流入候选
                    membershipInternalId = membership.id
                        ?: throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误"),
                )
            },
        )
    }

    private fun activeTenantIdByCode(code: String): Long {
        val service = tenantService
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户解析服务未装配")
        val tenant = service.getByCode(code)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: %s", code)
        val expireTime = tenant.expireTime
        if (tenant.status != 1 || (expireTime != null && expireTime.isBefore(LocalDateTime.now()))) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用或已过期: %s", code)
        }
        return tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户内部标识缺失: %s", code)
    }
}
