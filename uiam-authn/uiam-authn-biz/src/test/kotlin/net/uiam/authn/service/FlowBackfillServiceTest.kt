package net.uiam.authn.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 主因子回填服务（task-14 宽松口径）单测：
 * - FLOW_SESSION_EXPIRED → warn + null（"无 flow 继续"——flow 会话过期不该炸掉
 *   已成功的社交/QR/Passkey 主认证，页面可重开 flow）；
 * - FLOW_STAGE_INVALID / 其它业务异常 → 原样传播（用户需看到拒绝）；
 * - 正常路径透传 [FlowEngine.recordPrimaryFactor] 结果。
 */
class FlowBackfillServiceTest {

    private val engine = mock(FlowEngine::class.java)
    private val service = FlowBackfillService(engine)

    @Test
    fun `正常路径透传引擎回填结果`() {
        val continuation = FlowInstanceResp(flowToken = "ftok", state = "PENDING")
        `when`(engine.recordPrimaryFactor("ftok", 77L, 77L)).thenReturn(continuation)

        assertEquals(continuation, service.recordPrimaryFactorLenient("ftok", 77L, 77L))
    }

    @Test
    fun `flow 会话过期转 warn 并返回 null 不中断主流程`() {
        `when`(engine.recordPrimaryFactor("expired", 77L, 77L)).thenThrow(
            ProblemException(ErrorCodeEnum.FLOW_SESSION_EXPIRED.problemCode, "认证会话已过期")
        )

        assertNull(service.recordPrimaryFactorLenient("expired", 77L, 77L))
    }

    @Test
    fun `flow 阶段失配等其它业务异常原样传播`() {
        `when`(engine.recordPrimaryFactor("ftok", 77L, 77L)).thenThrow(
            ProblemException(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, "提交与当前步骤不符")
        )

        val ex = assertThrows<ProblemException> {
            service.recordPrimaryFactorLenient("ftok", 77L, 77L)
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
    }
}
