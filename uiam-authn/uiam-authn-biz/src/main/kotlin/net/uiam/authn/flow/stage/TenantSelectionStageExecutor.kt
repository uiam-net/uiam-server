package net.uiam.authn.flow.stage

import org.springframework.stereotype.Component
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * TENANT_SELECTION stage 执行器（task-9）。
 *
 * 与既有 `TenantSelectionTokenService` 的候选确认同语义，但候选来源改为 flow 会话：
 * `req.tenantCode` 必须命中 [FlowSessionState.tenantCandidates]（IDENTIFICATION ≥2
 * 命中时引擎存入），命中即 TENANT_SELECTED 证据 + 候选的 membership 内部 id——
 * 不再签发一次性 selection token（会话本身就是凭证边界，且候选只来自凭据验证
 * 通过的租户，见 CrossTenantCredentialDiscovery）。
 */
@Component
open class TenantSelectionStageExecutor : AuthnStageExecutor {

    override fun stageType() = StageTypeEnum.TENANT_SELECTION

    override fun execute(state: FlowSessionState, stage: AuthnStageEntity, req: StageExecuteReq): StageExecutionResult {
        val tenantCode = req.tenantCode
        val candidate = state.tenantCandidates.firstOrNull { it.code == tenantCode }
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "无效的租户选择")

        return StageExecutionResult(
            evidence = setOf(AuthnEvidenceEnum.TENANT_SELECTED),
            identifiedMembershipInternalId = candidate.membershipInternalId,
        )
    }
}
