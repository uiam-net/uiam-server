package net.uiam.authn.service

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 主因子证据回填服务实现（task-14，spec §6.3）
 *
 * 薄委托 [FlowEngine.recordPrimaryFactor]（task-10），仅落地 task-14 裁决的
 * 回填异常口径（见 [IFlowBackfillService.recordPrimaryFactorLenient]）：
 * 会话过期 → warn + null（无 flow 继续）；其余 FLOW_* 业务异常原样传播。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Service
open class FlowBackfillService(
    private val engine: FlowEngine,
) : IFlowBackfillService {

    private val logger = LoggerFactory.getLogger(FlowBackfillService::class.java)

    override fun recordPrimaryFactorLenient(
        flowToken: String,
        membershipInternalId: Long,
        userInternalId: Long,
    ): FlowInstanceResp? {
        return try {
            engine.recordPrimaryFactor(flowToken, membershipInternalId, userInternalId)
        } catch (ex: ProblemException) {
            if (ex.code == ErrorCodeEnum.FLOW_SESSION_EXPIRED.problemCode) {
                // 裁决：flow 会话过期不该终止已成功的主认证（页面可重开 flow），按"无 flow"处理
                logger.warn(
                    "Flow session gone during primary-factor backfill, continue without flow: " +
                        "flowToken={}, membershipInternalId={}, reason={}",
                    flowToken, membershipInternalId, ex.message,
                )
                null
            } else {
                throw ex
            }
        }
    }
}
