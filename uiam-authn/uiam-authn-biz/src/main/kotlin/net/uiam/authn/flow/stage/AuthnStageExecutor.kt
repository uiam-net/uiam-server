package net.uiam.authn.flow.stage

import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.domain.resp.StageLaunchResp
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.TenantCandidate

/**
 * 单个 stage 执行器产出（task-9；服务端内部管道模型，不出 HTTP——引擎（task-10）
 * 据此把证据 / 识别 id / 候选 / launch 写回 [FlowSessionState] 并决定下一步）。
 *
 * 签名是 task-10 引擎的依赖契约，勿随意改动。
 *
 * @property evidence 本次执行产出的证据（IDENTIFICATION 单命中 → PASSWORD_PASSED、
 *   MFA_VALIDATE 通过 → MFA_PASSED、TENANT_SELECTION 命中 → TENANT_SELECTED；
 *   多命中选择态与 METHOD_CHOOSER 不产证据）
 * @property identifiedMembershipInternalId 已识别的成员关系内部 id（IDENTIFICATION 单命中 /
 *   TENANT_SELECTION 命中候选时产出）
 * @property identifiedUserInternalId 已识别的用户内部 id（IDENTIFICATION 单命中时产出；
 *   本系统登录面服务（MFA/签发 token）口径的 user id 即 membership 内部 id）
 * @property tenantCandidates 多租户候选（IDENTIFICATION ≥2 命中时产出，对应现状
 *   "多命中进选择态"——不发证据）
 * @property launch METHOD_CHOOSER 选中社交/QR/Passkey 时下发的启动描述，其余为 null
 */
data class StageExecutionResult(
    val evidence: Set<AuthnEvidenceEnum> = emptySet(),
    val identifiedMembershipInternalId: Long? = null,
    val identifiedUserInternalId: Long? = null,
    val tenantCandidates: List<TenantCandidate> = emptyList(),
    val launch: StageLaunchResp? = null,
)

/**
 * 认证 stage 执行器 SPI（task-9，spec §六）。
 *
 * 执行器只做"执行当前 stage"这一件事：复用既有认证服务（验密发现 / MFA 验码 /
 * 会话内候选确认 / connector auth-url），不改会话状态、不评估 policy——
 * 证据写入与 binding 推进（含 policy 评估）是引擎（task-10）职责。
 *
 * 业务失败一律走 throwError（`net.uiam.core.exception`），由引擎决定
 * 计数 / 终止语义。
 */
interface AuthnStageExecutor {
    /** 本执行器对应的 stage 类型（引擎按 binding 的 stage_type 路由） */
    fun stageType(): StageTypeEnum

    /**
     * 执行当前 stage。
     *
     * @param state flow 会话状态（只读——执行器不改状态）
     * @param stage 当前 binding 指向的 stage 配置（[AuthnStageEntity.config] 类型化参数）
     * @param req 统一 execute 请求体（字段按 stage_type 校验）
     */
    fun execute(state: FlowSessionState, stage: AuthnStageEntity, req: StageExecuteReq): StageExecutionResult
}
