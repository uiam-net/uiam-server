package net.uiam.authn.flow.stage

import org.springframework.stereotype.Component
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.service.IMfaService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * MFA_VALIDATE stage 执行器（task-9）。
 *
 * 复用 [IMfaService.verifyMfaCode]——`AuthController` `POST /v1/auth/mfa/verify`
 * 委托的同一验码方法（备份码 → TOTP → SMS/Email 依次尝试），不重写任何验码规则；
 * 失败文案与既有端点同口径。
 *
 * flow 会话无 mfa_token 概念：已识别用户直接取 [FlowSessionState.identifiedUserInternalId]
 * （IDENTIFICATION 产出），无需 pending token 中转。
 */
@Component
open class MfaValidateStageExecutor(
    private val mfaService: IMfaService,
) : AuthnStageExecutor {

    override fun stageType() = StageTypeEnum.MFA_VALIDATE

    override fun execute(state: FlowSessionState, stage: AuthnStageEntity, req: StageExecuteReq): StageExecutionResult {
        val userId = state.identifiedUserInternalId
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "尚未识别用户，不能进行 MFA 验证")
        val code = req.code ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "缺少 MFA 验证码")

        val mfaResult = mfaService.verifyMfaCode(userId, code)
        if (!mfaResult.success) {
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "MFA 验证码错误")
        }
        return StageExecutionResult(evidence = setOf(AuthnEvidenceEnum.MFA_PASSED))
    }
}
