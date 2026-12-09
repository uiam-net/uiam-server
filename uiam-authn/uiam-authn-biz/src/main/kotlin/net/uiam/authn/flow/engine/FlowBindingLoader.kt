package net.uiam.authn.flow.engine

import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository

/**
 * flow 内一个有序可执行 binding 的装配视图（task-10 引擎的推进单位）。
 *
 * 签名是 Task 11/14 的依赖契约，勿随意改动。
 *
 * @property bindingUuid 流程-阶段绑定的 uuid（外部提交 executeStage 的路径标识）
 * @property orderNum 阶段执行顺序（升序）
 * @property stage binding 指向的 stage 配置实例
 * @property policies 挂在该 binding 上的 policy 集（含 negate，已从 binding 行拷贝）
 */
data class BindingView(
    val bindingUuid: String,
    val orderNum: Int,
    val stage: AuthnStageEntity,
    val policies: List<AuthnPolicyEntity>,
)

/**
 * flow 绑定装载器（task-10）：把 flow 的 stage 绑定与挂在绑定上的 policy
 * 装配为引擎可推进的 [BindingView] 有序列表。
 *
 * 装配规则：
 * - 绑定按 order_num 升序（[AuthnFlowStageBindingRepository.listByFlowOrdered]）；
 * - stage 缺失（被删）或已禁用的绑定不进列表（引擎视为不存在）；
 * - policy 从 [AuthnFlowPolicyBindingRepository.listByStageBinding] 逐行解析，
 *   **negate 从 binding 行拷贝进 policy 实体的内存字段**（DB 无策略级 negate 列，
 *   Task 7 裁决——评估器读 `AuthnPolicyEntity.negate`）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
class FlowBindingLoader(
    private val stageBindingRepo: AuthnFlowStageBindingRepository,
    private val stageRepo: AuthnStageRepository,
    private val policyBindingRepo: AuthnFlowPolicyBindingRepository,
    private val policyRepo: AuthnPolicyRepository,
) {

    /**
     * 装载 flow 的全部可执行 binding（order_num 升序）
     */
    fun load(flowInternalId: Long): List<BindingView> =
        stageBindingRepo.listByFlowOrdered(flowInternalId).mapNotNull { binding ->
            val stageId = binding.stageId ?: return@mapNotNull null
            val stage = stageRepo.findById(stageId)?.takeIf { it.isActive() } ?: return@mapNotNull null
            val bindingUuid = binding.uuid ?: return@mapNotNull null
            BindingView(
                bindingUuid = bindingUuid,
                orderNum = binding.orderNum ?: 0,
                stage = stage,
                policies = toPolicies(policyBindingRepo.listByStageBinding(binding.id ?: return@mapNotNull null)),
            )
        }

    /**
     * 装载 flow 级挂载的 policy 集（start 时的 DENY 评估入参），
     * negate 组装规则与 [load] 一致
     */
    fun loadFlowPolicies(flowInternalId: Long): List<AuthnPolicyEntity> =
        toPolicies(policyBindingRepo.listByFlow(flowInternalId))

    /**
     * binding 行 → policy 实体（含 negate 拷贝）。
     *
     * 装载阶段无策略实例可对应（被删）时静默丢弃——挂载点残留的悬空引用不阻断登录。
     */
    private fun toPolicies(bindings: List<AuthnFlowPolicyBindingEntity>): List<AuthnPolicyEntity> =
        bindings.mapNotNull { binding ->
            val policyId = binding.policyId ?: return@mapNotNull null
            policyRepo.findById(policyId)?.also { it.negate = binding.negate }
        }
}
