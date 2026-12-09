package net.uiam.authn.flow.stage

import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.FlowMethodTypeEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.domain.resp.StageLaunchResp
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * METHOD_CHOOSER stage 执行器（task-9）。
 *
 * `req.method` 解析（对齐托管登录页 JS 的入口集合）：
 * - `password` → 空结果（引擎把 currentStage 切到 IDENTIFICATION binding）；
 * - `social:<connector_type>` → 复用 [SocialLoginService.getAuthorizationInfo]
 *   （`GET /v1/connectors/{type}/auth-url` 端点委托的同一 service），映射逻辑与该
 *   端点响应字段一致：mode 小写枚举名（redirect|embedded）、authUrl、sdkUrl、state、params；
 * - `passkey` / `qr` → `mode="direct"`（页面转既有端点，见 task-15）；
 * - 其余值 → FLOW_STAGE_INVALID。
 *
 * redirect_uri 与托管页 `startSocial` 同形（provider 回跳既有
 * `/v1/connectors/{type}/redirect-callback`）；站点对外基地址部署期配置
 * （`uiam.authn.flow.social-callback-base-url`）。注意 fail-closed：基地址未配置时
 * redirect_uri 只剩相对路径，会被 `SocialLoginService.validateRedirectUri` 直接以
 * INVALID_PARAMETER 拒绝——社交启动在配置前不可用（由 task-14/15 接线定稿）。
 */
@Component
open class MethodChooserStageExecutor(
    private val socialLoginService: SocialLoginService,
    @Value("\${uiam.authn.flow.social-callback-base-url:}")
    private val socialCallbackBaseUrl: String = "",
) : AuthnStageExecutor {

    override fun stageType() = StageTypeEnum.METHOD_CHOOSER

    override fun execute(state: FlowSessionState, stage: AuthnStageEntity, req: StageExecuteReq): StageExecutionResult {
        val method = req.method ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "未选择认证方式")
        return StageExecutionResult(launch = launchMethod(state, method))
    }

    /**
     * 解析并启动认证方式（供 [execute] 与 IDENTIFICATION stage 直接启动替代登录方式共用）。
     *
     * - `password` → null（切回 / 留驻账密识别）
     * - `passkey` / `qr` → `mode="direct"`
     * - `social:<connector_type>` → S1 静态 redirect_uri + flowToken 写入 Redis state
     */
    open fun launchMethod(state: FlowSessionState, method: String): StageLaunchResp? {
        return when {
            method == FlowMethodTypeEnum.PASSWORD.wire -> null
            method == FlowMethodTypeEnum.PASSKEY.wire || method == FlowMethodTypeEnum.QR.wire ->
                StageLaunchResp(mode = MODE_DIRECT)
            method.startsWith(FlowMethodTypeEnum.SOCIAL.wire + ":") ->
                socialLaunch(state, method.removePrefix(FlowMethodTypeEnum.SOCIAL.wire + ":"))
            else -> throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "未知的认证方式: %s", method)
        }
    }

    /** 社交启动：复用既有 auth-url service，静态 redirect_uri + flowToken 写入 Redis state */
    private fun socialLaunch(state: FlowSessionState, connectorType: String): StageLaunchResp {
        if (connectorType.isBlank()) {
            throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "未指定社交连接器")
        }
        val spaceId = state.spaceInternalId
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "会话缺少空间上下文，无法发起社交登录")

        val info = socialLoginService.getAuthorizationInfo(
            spaceId,
            connectorType,
            socialRedirectUri(connectorType),
            state.flowToken.takeIf { it.isNotBlank() },
        )
        return StageLaunchResp(
            mode = info.mode.name.lowercase(),
            authUrl = info.authUrl,
            sdkUrl = info.sdkUrl,
            state = info.state,
            params = info.params,
        )
    }

    private fun socialRedirectUri(connectorType: String): String =
        socialCallbackBaseUrl.trimEnd('/') + REDIRECT_CALLBACK_PATH + connectorType + "/redirect-callback"

    companion object {
        /** passkey/qr 页面转既有端点执行，launch 仅声明形态 */
        private const val MODE_DIRECT = "direct"

        private const val REDIRECT_CALLBACK_PATH = "/v1/connectors/"
    }
}
