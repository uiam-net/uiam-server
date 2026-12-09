package net.uiam.bridge.writeback

import java.time.Duration
import java.util.TreeMap
import java.util.concurrent.CompletableFuture
import kotlin.test.AfterTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.argThat
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.times
import org.springframework.core.env.Environment
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import net.uiam.core.service.security.SecretEncryptionService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper

/**
 * [BridgeWritebackRelayer] 单测（mockito + 真实 AckService）：
 *
 * - 到期 pending 行按 `sync.writeback` 推送（event_uuid / seq_no / entity_type /
 *   operation / external_id? / payload，30 s 超时）；payload 是解密后的规范化载荷；
 * - applied=true → delivered + external_id 回填 + 补建 managed=false 绑定；
 * - applied=false / 不可达（在线检查后才失败）→ 退避重排：2^n × 10 s（60 s 封顶）；
 * - 第 8 次尝试失败 → dead_letter；
 * - 离线/禁用源：事件暂缓 +30 s（deferDue，不消耗重试、不认领），避免占满
 *   findDue 窗口饿死其它源；源已删除/引用缺失、载荷不可解密 → 一次性死信；
 * - 已被其它节点认领（claim = 0）→ 跳过。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class BridgeWritebackRelayerTest {

    private val outboxRepository = mock(IdentitySourceWritebackOutboxRepository::class.java)
    private val sourceRepository = mock(IdentitySourceRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val tunnelRpc = mock(BridgeTunnelRpc::class.java)

    /** SecretEncryptionService 需非 prod Environment（mock 默认返回 null，显式 stub 空数组） */
    private val secretEncryptionService = SecretEncryptionService(mock(Environment::class.java).apply {
        `when`(activeProfiles).thenReturn(emptyArray())
    })

    /** 中继与 ack 服务走真实协作（退避/回填逻辑在 ack 服务，测试行为而非 mock 协作） */
    private val ackService = BridgeWritebackAckService(outboxRepository, bindingRepository, sourceRepository)
    private val relayer = BridgeWritebackRelayer(
        outboxRepository,
        sourceRepository,
        tunnelRpc,
        secretEncryptionService,
        ackService,
    )

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    private val eventUuid = "01980000-0000-7000-8000-00000000ee01"

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    private fun payloadMap(): Map<String, Any?> = linkedMapOf(
        "membership_id" to "m-uuid-21",
        "username" to "alice",
        "email" to "alice@example.com",
        "phone" to "+8613800000000",
        "status" to 1,
        "member_type" to "STANDARD",
    )

    private fun encryptedPayloadJson(): String {
        val canonical = jsonMapper.writeValueAsString(
            TreeMap<String, Any?>().apply { payloadMap().forEach { (k, v) -> put(k, v) } },
        )
        return jsonMapper.writeValueAsString(mapOf("enc" to secretEncryptionService.encrypt(canonical)))
    }

    private fun event(
        id: Long = 501L,
        retryCount: Int = 0,
        status: String = IdentitySourceWritebackOutboxRepository.STATUS_PENDING,
        externalId: String? = null,
    ) = IdentitySourceWritebackOutboxEntity(
        id = id,
        uuid = eventUuid,
        tenantId = 1L,
        sourceId = 1L,
        entityType = BridgeEntityType.USER,
        operation = BridgeWritebackOperation.UPSERT,
        externalId = externalId,
        internalId = 21L,
        payloadJson = encryptedPayloadJson(),
        status = status,
        retryCount = retryCount,
        nextRetryAt = java.time.OffsetDateTime.now(),
    )

    private fun source(id: Long = 1L) = IdentitySourceEntity(
        id = id,
        uuid = "src-uuid-1",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
    )

    private fun stubDueEvent(e: IdentitySourceWritebackOutboxEntity) {
        `when`(outboxRepository.findDue(any(), any())).thenReturn(listOf(e))
        `when`(sourceRepository.findById(1L)).thenReturn(source())
        `when`(tunnelRpc.isOnline("src-uuid-1")).thenReturn(true)
        `when`(outboxRepository.claimDue(eq(501L), any())).thenReturn(1)
        `when`(outboxRepository.findByUuid(eventUuid)).thenReturn(e)
    }

    private fun stubAnswer(answer: Map<String, Any?>) {
        `when`(
            tunnelRpc.request(eq("src-uuid-1"), eq(BridgeTunnelMethods.SYNC_WRITEBACK), any(), any())
        ).thenReturn(CompletableFuture.completedFuture(answer))
    }

    @Test
    fun `pending event is pushed as sync writeback with event_uuid and seq_no`() {
        stubDueEvent(event())
        stubAnswer(mapOf("applied" to true, "external_id" to "EMP_9"))

        relayer.relayDueEvents()

        verify(tunnelRpc).request(
            eq("src-uuid-1"),
            eq(BridgeTunnelMethods.SYNC_WRITEBACK),
            argThat { payload ->
                payload["event_uuid"] == eventUuid &&
                    payload["seq_no"] == 501L &&
                    payload["entity_type"] == "user" &&
                    payload["operation"] == "upsert" &&
                    @Suppress("UNCHECKED_CAST")
                    (payload["payload"] as Map<String, Any?>)["username"] == "alice"
            },
            argThat { timeout -> timeout == Duration.ofSeconds(30) },
        )
        verify(outboxRepository).markDelivered(501L)
    }

    @Test
    fun `applied true marks delivered and backfills the binding for a new external id`() {
        stubDueEvent(event(externalId = null))
        stubAnswer(mapOf("applied" to true, "external_id" to "EMP_9"))
        `when`(bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))).thenReturn(emptyMap())

        relayer.relayDueEvents()

        verify(outboxRepository).markDelivered(501L)
        verify(outboxRepository).updateExternalId(501L, "EMP_9")
        val captor = argumentCaptor<IdentitySourceBindingEntity>()
        verify(bindingRepository).insert(captor.capture())
        val binding = captor.firstValue
        assertEquals(1L, binding.tenantId)
        assertEquals(9L, binding.spaceId)
        assertEquals(1L, binding.sourceId)
        assertEquals(BridgeEntityType.USER, binding.entityType)
        assertEquals("EMP_9", binding.externalId)
        assertEquals(21L, binding.internalId)
        assertEquals(false, binding.managedBySource)
    }

    @Test
    fun `applied false schedules a retry with backoff`() {
        val message = "ERP 部门不存在"
        // retry 1 → +20 s（2^1 × 10 s）
        stubDueEvent(event(retryCount = 0))
        stubAnswer(mapOf("applied" to false, "error_message" to message))
        relayer.relayDueEvents()
        assertRetryBackoff(newCount = 1, expectedSeconds = 20, message = message)
        // retry 4 → +160 s（2^4 × 10 s）
        stubDueEvent(event(retryCount = 3))
        stubAnswer(mapOf("applied" to false, "error_message" to message))
        relayer.relayDueEvents()
        assertRetryBackoff(newCount = 4, expectedSeconds = 160, message = message)
        // retry 7 → +600 s（2^7 封顶 60 × 10 s）
        stubDueEvent(event(retryCount = 6))
        stubAnswer(mapOf("applied" to false, "error_message" to message))
        relayer.relayDueEvents()
        assertRetryBackoff(newCount = 7, expectedSeconds = 600, message = message)
    }

    private fun assertRetryBackoff(newCount: Int, expectedSeconds: Long, message: String) {
        val whenCaptor = argumentCaptor<java.time.OffsetDateTime>()
        verify(outboxRepository).markRetry(eq(501L), eq(newCount), whenCaptor.capture(), eq(message))
        val delay = whenCaptor.firstValue.toEpochSecond() - java.time.OffsetDateTime.now().toEpochSecond()
        assertTrue(
            delay in (expectedSeconds - 5)..(expectedSeconds + 5),
            "retry $newCount 的退避应为 +$expectedSeconds s，实际 +$delay s",
        )
    }

    @Test
    fun `dead letter after 8 attempts`() {
        stubDueEvent(event(retryCount = 7))
        stubAnswer(mapOf("applied" to false, "error_message" to "still failing"))

        relayer.relayDueEvents()

        verify(outboxRepository).markDeadLetter(501L, "still failing")
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
    }

    @Test
    fun `offline source defers its events instead of leaving them due`() {
        `when`(outboxRepository.findDue(any(), any())).thenReturn(listOf(event()))
        `when`(sourceRepository.findById(1L)).thenReturn(source())
        `when`(tunnelRpc.isOnline("src-uuid-1")).thenReturn(false)

        relayer.relayDueEvents()

        // 暂缓 ≈ +30 s：离线源的事件让出 findDue 窗口，不饿死其它源/租户
        val whenCaptor = argumentCaptor<java.time.OffsetDateTime>()
        verify(outboxRepository).deferDue(eq(501L), whenCaptor.capture())
        val delay = whenCaptor.firstValue.toEpochSecond() - java.time.OffsetDateTime.now().toEpochSecond()
        assertTrue(delay in 25..35, "离线源的事件应暂缓 ≈ +30 s，实际 +$delay s")
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(outboxRepository, never()).claimDue(any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
        verify(outboxRepository, never()).markDeadLetter(any(), any())
        verify(outboxRepository, never()).markDelivered(any())
    }

    @Test
    fun `disabled source defers its events`() {
        `when`(outboxRepository.findDue(any(), any())).thenReturn(listOf(event()))
        `when`(sourceRepository.findById(1L)).thenReturn(source().copy(status = 0))

        relayer.relayDueEvents()

        val whenCaptor = argumentCaptor<java.time.OffsetDateTime>()
        verify(outboxRepository).deferDue(eq(501L), whenCaptor.capture())
        val delay = whenCaptor.firstValue.toEpochSecond() - java.time.OffsetDateTime.now().toEpochSecond()
        assertTrue(delay in 25..35, "禁用源的事件应暂缓 ≈ +30 s，实际 +$delay s")
        verify(tunnelRpc, never()).isOnline(any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(outboxRepository, never()).claimDue(any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
    }

    @Test
    fun `event whose source was removed is dead-lettered`() {
        `when`(outboxRepository.findDue(any(), any())).thenReturn(listOf(event()))
        `when`(sourceRepository.findById(1L)).thenReturn(null)

        relayer.relayDueEvents()

        verify(outboxRepository).markDeadLetter(501L, "回写目标身份源已不存在")
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(outboxRepository, never()).claimDue(any(), any())
        verify(outboxRepository, never()).deferDue(any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
    }

    @Test
    fun `undecryptable payload is dead-lettered once and never retried`() {
        val corrupt = event().copy(payloadJson = """{"enc":"not-a-valid-ciphertext"}""")
        `when`(outboxRepository.findDue(any(), any()))
            .thenReturn(listOf(corrupt))       // 第一轮：到期行
            .thenReturn(emptyList())            // 第二轮：终态后不再到期
        `when`(sourceRepository.findById(1L)).thenReturn(source())
        `when`(tunnelRpc.isOnline("src-uuid-1")).thenReturn(true)
        `when`(outboxRepository.claimDue(eq(501L), any())).thenReturn(1)

        relayer.relayDueEvents()
        relayer.relayDueEvents()

        // 永久性载荷失败 → 一次性死信（固定文案，不含载荷/异常内容），第二轮不再认领
        verify(outboxRepository, times(1)).markDeadLetter(501L, "payload undecryptable")
        verify(outboxRepository, times(1)).claimDue(eq(501L), any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
        verify(outboxRepository, never()).deferDue(any(), any())
    }

    @Test
    fun `a row claimed by another node is skipped`() {
        stubDueEvent(event())
        stubAnswer(mapOf("applied" to true))
        `when`(outboxRepository.claimDue(eq(501L), any())).thenReturn(0)

        relayer.relayDueEvents()

        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(outboxRepository, never()).markRetry(any(), any(), any(), any())
        verify(outboxRepository, never()).markDelivered(any())
    }

    @Test
    fun `unreachable after the online check consumes a retry`() {
        stubDueEvent(event())
        `when`(
            tunnelRpc.request(eq("src-uuid-1"), eq(BridgeTunnelMethods.SYNC_WRITEBACK), any(), any())
        ).thenReturn(
            CompletableFuture.failedFuture(ProblemException("identity_source_unreachable", detail = "源不在线")),
        )

        relayer.relayDueEvents()

        val whenCaptor = argumentCaptor<java.time.OffsetDateTime>()
        verify(outboxRepository).markRetry(eq(501L), eq(1), whenCaptor.capture(), eq("源不在线"))
        val delay = whenCaptor.firstValue.toEpochSecond() - java.time.OffsetDateTime.now().toEpochSecond()
        assertTrue(delay in 15..25, "失败尝试 1 的退避应为 +20 s，实际 +$delay s")
        verify(outboxRepository, never()).markDelivered(any())
    }

    @Test
    fun `adapter error consumes a retry with the adapter message`() {
        stubDueEvent(event())
        `when`(
            tunnelRpc.request(eq("src-uuid-1"), eq(BridgeTunnelMethods.SYNC_WRITEBACK), any(), any())
        ).thenReturn(
            CompletableFuture.failedFuture(
                net.uiam.bridge.tunnel.BridgeTunnelRemoteException("erp_validation", "部门编码重复"),
            ),
        )

        relayer.relayDueEvents()

        verify(outboxRepository).markRetry(eq(501L), eq(1), any(), eq("部门编码重复"))
    }

    @Test
    fun `relay cycle never throws even when a single event fails`() {
        // findDue 本身抛错（基础设施抖动）→ 调度方法静默返回
        `when`(outboxRepository.findDue(any(), any())).thenThrow(RuntimeException("db down"))
        relayer.relayDueEvents()
        verify(tunnelRpc, never()).request(any(), any(), any(), any())

        // 单个事件投递链路抛错（如 ack 服务读失败）→ 其余事件不受影响
        `when`(outboxRepository.findDue(any(), any())).thenReturn(listOf(event(id = 601L), event(id = 602L)))
        `when`(sourceRepository.findById(1L)).thenReturn(source())
        `when`(tunnelRpc.isOnline("src-uuid-1")).thenReturn(true)
        `when`(outboxRepository.claimDue(eq(601L), any())).thenReturn(1)
        `when`(outboxRepository.claimDue(eq(602L), any())).thenReturn(1)
        `when`(outboxRepository.findByUuid(eventUuid)).thenThrow(RuntimeException("read race"))
        stubAnswer(mapOf("applied" to true))

        relayer.relayDueEvents()

        verify(tunnelRpc, times(2)).request(any(), any(), any(), any())
    }
}
