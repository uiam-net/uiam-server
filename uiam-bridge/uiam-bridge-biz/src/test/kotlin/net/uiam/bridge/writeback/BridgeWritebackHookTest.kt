package net.uiam.bridge.writeback

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.fail
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.times
import org.springframework.core.env.Environment
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.bridge.BridgeSyncContext
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import net.uiam.core.service.security.SecretEncryptionService
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime
import java.util.TreeMap
import kotlin.test.AfterTest

/**
 * [BridgeWritebackHook] 单测（mockito）：
 *
 * - 同步上下文内 no-op（反回声：事件源自 ERP 同步管线本身）；
 * - hybrid 下仍被源托管（managed_by_source = true）的实体/成员不回写；
 * - 到每个 writeback-enabled 目标各入队一条 pending 行：external_id 取既有绑定，
 *   payload 以 `{"enc": "<enc:v1 密文>"}` 包装落库（USER 载荷含联系方式，静态加密）；
 * - 无 writeback-enabled 目标 → 无入队；
 * - ROLE_ASSIGNMENT 以 subjectMembershipId 的 USER 托管位为跳过锚点；
 * - 捕获失败绝不向业务写路径抛出（ERROR 只带 entity type + internal id）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class BridgeWritebackHookTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val outboxRepository = mock(IdentitySourceWritebackOutboxRepository::class.java)

    /** SecretEncryptionService 需非 prod Environment（mock 默认返回 null，显式 stub 空数组） */
    private val secretEncryptionService = SecretEncryptionService(mock(Environment::class.java).apply {
        `when`(activeProfiles).thenReturn(emptyArray())
    })

    private val hook = BridgeWritebackHook(
        identitySourceRepository,
        bindingRepository,
        outboxRepository,
        secretEncryptionService,
    )

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    private fun target(id: Long, mode: SovereigntyMode = SovereigntyMode.HYBRID) = IdentitySourceEntity(
        id = id,
        uuid = "01980000-0000-7000-8000-00000000aa0$id",
        tenantId = 1L,
        name = "老 ERP $id",
        code = "legacy-erp-$id",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
        sovereigntyMode = mode,
        writebackEnabled = true,
    )

    private fun userBinding(sourceId: Long, externalId: String, managed: Boolean, internalId: Long = 21L) =
        IdentitySourceBindingEntity(
            id = sourceId * 10,
            sourceId = sourceId,
            tenantId = 1L,
            entityType = BridgeEntityType.USER,
            externalId = externalId,
            internalId = internalId,
            managedBySource = managed,
        )

    private fun userEvent(
        operation: BridgeWritebackOperation = BridgeWritebackOperation.UPSERT,
        internalId: Long = 21L,
    ) = BridgeEntityChanged(
        entityType = BridgeEntityType.USER,
        operation = operation,
        tenantId = 1L,
        spaceId = 9L,
        internalId = internalId,
        payload = linkedMapOf(
            "membership_id" to "m-uuid-21",
            "username" to "alice",
            "display_name" to "Alice",
            "email" to "alice@example.com",
            "phone" to "+8613800000000",
            "position_code" to "P1",
            "position_name" to "Engineer",
            "status" to 1,
            "member_type" to "STANDARD",
        ),
    )

    private fun assignmentEvent(subjectMembershipId: Long = 21L) = BridgeEntityChanged(
        entityType = BridgeEntityType.ROLE_ASSIGNMENT,
        operation = BridgeWritebackOperation.UPSERT,
        tenantId = 1L,
        spaceId = 9L,
        internalId = 9001L,
        payload = linkedMapOf(
            "username" to "alice",
            "role_code" to "finance_admin",
        ),
        subjectMembershipId = subjectMembershipId,
    )

    /** 载荷规范化 JSON（键排序），与 hook 的 canonical 形状一致。 */
    private fun canonicalJson(payload: Map<String, Any?>): String {
        val sorted = TreeMap<String, Any?>().apply { payload.forEach { (k, v) -> put(k, v) } }
        return jsonMapper.writeValueAsString(sorted)
    }

    @Suppress("UNCHECKED_CAST")
    private fun unwrapEncrypted(payloadJson: String?): Map<String, Any?> {
        val wrapper = jsonMapper.readValue(payloadJson, Map::class.java) as Map<String, Any?>
        val ciphertext = wrapper["enc"] as? String
            ?: fail("payload_json 必须是 {\"enc\": 密文} 包装：$payloadJson")
        assertTrue(secretEncryptionService.isEncrypted(ciphertext), "enc 标量必须是 enc:v1 密文")
        val plain = secretEncryptionService.decrypt(ciphertext)
        return jsonMapper.readValue(plain, Map::class.java) as Map<String, Any?>
    }

    private fun capturedInserts(count: Int): List<IdentitySourceWritebackOutboxEntity> {
        val captor = argumentCaptor<IdentitySourceWritebackOutboxEntity>()
        verify(outboxRepository, times(count)).insert(captor.capture())
        return captor.allValues
    }

    @Test
    fun `skips inside a sync context`() {
        BridgeSyncContext.withSource(7L) {
            hook.onEntityChanged(userEvent())
        }

        verify(outboxRepository, never()).insert(any())
        verify(identitySourceRepository, never()).listWritebackTargets(any())
        verify(bindingRepository, never())
            .findByInternalIds(any(), any(), any<Collection<Long>>())
    }

    @Test
    fun `skips entities still managed by the source in hybrid`() {
        `when`(identitySourceRepository.listWritebackTargets(1L)).thenReturn(listOf(target(1L)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding(1L, "EMP_001", managed = true)))

        hook.onEntityChanged(userEvent())

        verify(outboxRepository, never()).insert(any())
    }

    @Test
    fun `enqueues to every writeback-enabled source with the known external id`() {
        `when`(identitySourceRepository.listWritebackTargets(1L))
            .thenReturn(listOf(target(2L), target(1L)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding(1L, "EMP_001", managed = false)))
        `when`(
            bindingRepository.findByInternalIds(2L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(emptyMap())

        hook.onEntityChanged(userEvent())

        val inserted = capturedInserts(2)
        // 目标按 id 稳定序入队
        assertEquals(listOf(1L, 2L), inserted.map { it.sourceId })
        inserted.forEach { row ->
            assertEquals(1L, row.tenantId)
            assertEquals(BridgeEntityType.USER, row.entityType)
            assertEquals(BridgeWritebackOperation.UPSERT, row.operation)
            assertEquals(21L, row.internalId)
            assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_PENDING, row.status)
            assertEquals(0, row.retryCount)
            assertNotNull(row.nextRetryAt, "next_retry_at 必须立即可投递")
            assertTrue(row.nextRetryAt!!.toEpochSecond() >= OffsetDateTime.now().toEpochSecond() - 5)
        }
        assertEquals("EMP_001", inserted[0].externalId, "有绑定的目标带既有 external_id")
        assertEquals(null, inserted[1].externalId, "无绑定的目标 external_id 为空（适配器回执后回填）")
        // 加密包装：明文（含联系方式）绝不直接落库，解出的载荷是规范化（键排序）JSON
        assertEquals(canonicalJson(userEvent().payload), jsonMapper.writeValueAsString(unwrapEncrypted(inserted[0].payloadJson)))
        unwrapEncrypted(inserted[1].payloadJson)
    }

    @Test
    fun `no-op without writeback-enabled sources`() {
        `when`(identitySourceRepository.listWritebackTargets(1L)).thenReturn(emptyList())

        hook.onEntityChanged(userEvent())

        verify(outboxRepository, never()).insert(any())
        verify(bindingRepository, never())
            .findByInternalIds(any(), any(), any<Collection<Long>>())
    }

    @Test
    fun `assignment of a native role to a still-managed member is not enqueued`() {
        `when`(identitySourceRepository.listWritebackTargets(1L)).thenReturn(listOf(target(1L)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding(1L, "EMP_001", managed = true)))

        hook.onEntityChanged(assignmentEvent(subjectMembershipId = 21L))

        verify(outboxRepository, never()).insert(any())
    }

    @Test
    fun `assignment to a claimed member is enqueued without external id`() {
        `when`(identitySourceRepository.listWritebackTargets(1L)).thenReturn(listOf(target(1L)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding(1L, "EMP_001", managed = false)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.ROLE_ASSIGNMENT, listOf(9001L))
        ).thenReturn(emptyMap())

        hook.onEntityChanged(assignmentEvent(subjectMembershipId = 21L))

        val inserted = capturedInserts(1)
        assertEquals(BridgeEntityType.ROLE_ASSIGNMENT, inserted[0].entityType)
        assertEquals(9001L, inserted[0].internalId)
        assertEquals(null, inserted[0].externalId, "新分配行尚无绑定，external_id 待适配器回执")
    }

    @Test
    fun `capture failure never propagates into the write path`() {
        `when`(identitySourceRepository.listWritebackTargets(1L)).thenThrow(RuntimeException("db down"))

        hook.onEntityChanged(userEvent())

        verify(outboxRepository, never()).insert(any())
    }
}
