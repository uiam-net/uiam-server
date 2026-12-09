package net.uiam.bridge.writeback

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import net.uiam.bridge.domain.enums.BridgeWritebackStatus
import net.uiam.bridge.domain.req.BridgeWritebackAckReq
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.AfterTest
import kotlin.test.assertTrue

/**
 * [BridgeWritebackAckService] 单测（mockito）：
 *
 * - applied = true → sent（delivered）+ 回填 external_id + 补建 managed_by_source = false 绑定；
 * - applied = false → 退避重排（retry_count + 1；2^n × 10 s、60 s 封顶）；耗尽（第 8 次）→ dead；
 * - 终态（sent/dead）幂等 no-op，回执原样回显 wire 状态；
 * - 他源事件 / 未知 uuid → resource_not_found（不泄露存在性）；
 * - stored → wire 映射只此一处：sent → delivered、pending → pending、dead → dead_letter；
 * - last_error 截断到 500 字符（列宽 VARCHAR(500)）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class BridgeWritebackAckServiceTest {

    private val outboxRepository = mock(IdentitySourceWritebackOutboxRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val sourceRepository = mock(IdentitySourceRepository::class.java)

    private val service = BridgeWritebackAckService(outboxRepository, bindingRepository, sourceRepository)

    @AfterTest
    fun tearDown() {
        net.uiam.core.context.RequestContext.clear()
    }

    private fun source(id: Long = 1L) = IdentitySourceEntity(
        id = id,
        uuid = "01980000-0000-7000-8000-00000000aa0$id",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
    )

    private fun event(
        uuid: String = "01980000-0000-7000-8000-00000000ee01",
        sourceId: Long = 1L,
        status: String = IdentitySourceWritebackOutboxRepository.STATUS_PENDING,
        retryCount: Int = 0,
        externalId: String? = null,
    ) = IdentitySourceWritebackOutboxEntity(
        id = 501L,
        uuid = uuid,
        tenantId = 1L,
        sourceId = sourceId,
        entityType = BridgeEntityType.USER,
        operation = net.uiam.core.domain.enums.bridge.BridgeWritebackOperation.UPSERT,
        externalId = externalId,
        internalId = 21L,
        payloadJson = """{"enc":"enc:v1:ciphertext"}""",
        status = status,
        retryCount = retryCount,
        nextRetryAt = OffsetDateTime.now(),
    )

    private fun stubFind(event: IdentitySourceWritebackOutboxEntity, vararg later: IdentitySourceWritebackOutboxEntity) {
        `when`(outboxRepository.findByUuid(event.uuid!!)).thenReturn(event, *later)
    }

    @Test
    fun `ack marks delivered and creates the binding for a new external id`() {
        stubFind(
            event(),
            event(),
            event(status = IdentitySourceWritebackOutboxRepository.STATUS_SENT),
        )
        `when`(bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))).thenReturn(emptyMap())
        `when`(sourceRepository.findById(1L)).thenReturn(source())

        val resp = service.ack(
            source(),
            "01980000-0000-7000-8000-00000000ee01",
            BridgeWritebackAckReq(applied = true, externalId = "EMP_009"),
        )

        assertEquals("01980000-0000-7000-8000-00000000ee01", resp.eventUuid)
        assertEquals(BridgeWritebackStatus.DELIVERED, resp.status)
        verify(outboxRepository).markDelivered(501L)
        verify(outboxRepository).updateExternalId(501L, "EMP_009")
        val captor = argumentCaptor<IdentitySourceBindingEntity>()
        verify(bindingRepository).insert(captor.capture())
        val binding = captor.firstValue
        assertEquals(1L, binding.tenantId)
        assertEquals(9L, binding.spaceId, "补建绑定的 space 取自身份源")
        assertEquals(1L, binding.sourceId)
        assertEquals(BridgeEntityType.USER, binding.entityType)
        assertEquals("EMP_009", binding.externalId)
        assertEquals(21L, binding.internalId)
        assertEquals(false, binding.managedBySource, "回写对象主权在 UIAM，绑定不再由源托管")
    }

    @Test
    fun `ack of a delivered event is an idempotent no-op`() {
        stubFind(event(status = IdentitySourceWritebackOutboxRepository.STATUS_SENT))

        val resp = service.ack(
            source(),
            "01980000-0000-7000-8000-00000000ee01",
            BridgeWritebackAckReq(applied = true, externalId = "EMP_009"),
        )

        assertEquals(BridgeWritebackStatus.DELIVERED, resp.status, "终态回执原样回显")
        verify(outboxRepository, never()).markDelivered(any())
        verify(outboxRepository, never()).updateExternalId(any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
        verify(outboxRepository, never()).markDeadLetter(any(), any())
        verify(bindingRepository, never()).insert(any())
    }

    @Test
    fun `ack for another source's event returns 404`() {
        stubFind(event(sourceId = 2L))

        val ex = assertThrows<ProblemException> {
            service.ack(
                source(id = 1L),
                "01980000-0000-7000-8000-00000000ee01",
                BridgeWritebackAckReq(applied = true),
            )
        }
        assertEquals("resource_not_found", ex.code)
        verify(outboxRepository, never()).markDelivered(any())

        // 未知 uuid 同响应（不泄露存在性）
        `when`(outboxRepository.findByUuid("unknown-uuid")).thenReturn(null)
        val unknown = assertThrows<ProblemException> {
            service.ack(source(), "unknown-uuid", BridgeWritebackAckReq(applied = true))
        }
        assertEquals("resource_not_found", unknown.code)
    }

    @Test
    fun `applied false schedules the first retry with the adapter error`() {
        stubFind(event())

        val resp = service.ack(
            source(),
            "01980000-0000-7000-8000-00000000ee01",
            BridgeWritebackAckReq(applied = false, errorMessage = "ERP 部门不存在"),
        )

        assertEquals(BridgeWritebackStatus.PENDING, resp.status, "重排后仍为 pending")
        verify(outboxRepository, never()).markDelivered(any())
        val whenCaptor = argumentCaptor<OffsetDateTime>()
        verify(outboxRepository).markRetry(eq(501L), eq(1), whenCaptor.capture(), eq("ERP 部门不存在"))
        val delay = whenCaptor.firstValue.toEpochSecond() - OffsetDateTime.now().toEpochSecond()
        assertTrue(delay in 15..25, "retry 1 的退避应为 +20 s，实际 +$delay s")
    }

    @Test
    fun `wire status maps stored codes to the wire enum`() {
        // sent → delivered
        stubFind(event(status = IdentitySourceWritebackOutboxRepository.STATUS_SENT))
        assertEquals(
            BridgeWritebackStatus.DELIVERED,
            service.ack(source(), "01980000-0000-7000-8000-00000000ee01", BridgeWritebackAckReq(applied = true)).status,
        )
        // dead → dead_letter（终态幂等回显）
        stubFind(event(status = IdentitySourceWritebackOutboxRepository.STATUS_DEAD))
        assertEquals(
            BridgeWritebackStatus.DEAD_LETTER,
            service.ack(source(), "01980000-0000-7000-8000-00000000ee01", BridgeWritebackAckReq(applied = false)).status,
        )
        // pending → pending（失败回执重排后仍是待投递）
        stubFind(event())
        assertEquals(
            BridgeWritebackStatus.PENDING,
            service.ack(source(), "01980000-0000-7000-8000-00000000ee01", BridgeWritebackAckReq(applied = false)).status,
        )
    }

    @Test
    fun `exhausted event dead letters on a failed ack`() {
        stubFind(
            event(retryCount = 7),
            event(retryCount = 7),
            event(status = IdentitySourceWritebackOutboxRepository.STATUS_DEAD, retryCount = 7),
        )

        val resp = service.ack(
            source(),
            "01980000-0000-7000-8000-00000000ee01",
            BridgeWritebackAckReq(applied = false, errorMessage = "still failing"),
        )

        assertEquals(BridgeWritebackStatus.DEAD_LETTER, resp.status)
        verify(outboxRepository).markDeadLetter(501L, "still failing")
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
    }

    @Test
    fun `last error is truncated to 500 characters`() {
        stubFind(event())
        val longError = "x".repeat(700)

        service.ack(source(), "01980000-0000-7000-8000-00000000ee01", BridgeWritebackAckReq(applied = false, errorMessage = longError))

        val captor = argumentCaptor<String>()
        verify(outboxRepository).markRetry(eq(501L), eq(1), any(), captor.capture())
        assertEquals(500, captor.firstValue.length, "last_error 列宽 VARCHAR(500)，必须截断")
    }
}
