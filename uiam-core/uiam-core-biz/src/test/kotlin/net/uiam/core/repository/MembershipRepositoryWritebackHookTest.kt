package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.any
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.crypto.TestUiamCryptoKeys
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [MembershipRepository] 回写事件捕获测试（legacy ERP sidecar bridge Task 3）。
 *
 * insert/update 落库成功后在同一事务内经 `ObjectProvider<IBridgeWritebackHook>` 投递
 * USER upsert/disable 事件（回写发件箱入队载荷，Task 10 消费）：
 * - insertMembership → USER upsert；
 * - updateMembership → 行已软删或 status=DISABLED → USER disable，否则 USER upsert；
 * - 无 hook bean（ifAvailable=null）→ 不回调、不报错（seam 惰性，Task 10 前保持 inert）。
 *
 * 事件载荷是内存 map（wire 键名），本任务只断言事件结构，不落库不落日志。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class MembershipRepositoryWritebackHookTest {

    private val crypto = TestUiamCryptoKeys.service()
    private val hook = mock(IBridgeWritebackHook::class.java)

    /** 回写事件收集（doAnswer 旁路捕获，规避 Mockito any/capture 对非空 Kotlin 参数的 null 语义） */
    private val events = mutableListOf<BridgeEntityChanged>()

    /** 无条件返回 1 行影响数的 canned provider（只关心写侧绑定，与 CryptoTest 同款 MockConnection）。 */
    private class WriteOk : org.jooq.tools.jdbc.MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> = arrayOf(MockResult(1, null))
    }

    @Suppress("UNCHECKED_CAST")
    private fun hookProvider(available: Boolean): ObjectProvider<IBridgeWritebackHook> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<IBridgeWritebackHook>
        `when`(provider.ifAvailable).thenReturn(if (available) hook else null)
        return provider
    }

    @BeforeEach
    fun setUp() {
        doAnswer { invocation ->
            events.add(invocation.getArgument(0))
            Unit
        }.`when`(hook).onEntityChanged(anyEvent())
    }

    private fun repo(provider: ObjectProvider<IBridgeWritebackHook>): MembershipRepository =
        MembershipRepository(
            DSL.using(org.jooq.tools.jdbc.MockConnection(WriteOk()), SQLDialect.MYSQL),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
            crypto,
            writebackHook = provider,
        )

    private fun member(status: Int) = MembershipEntity(
        id = 1L,
        uuid = "m-1",
        tenantId = 200L,
        spaceId = 77L,
        username = "alice",
        displayName = "Alice",
        email = "alice@x.com",
        phone = "13800000000",
        memberType = MembershipEntity.MEMBER_TYPE_STANDARD,
        status = status,
    )

    // Mockito 5 any() 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 RolePrivilegeEventPublishTest 裁定）
    private fun anyEvent(): BridgeEntityChanged = any() ?: BridgeEntityChanged(
        entityType = BridgeEntityType.USER,
        operation = BridgeWritebackOperation.UPSERT,
        tenantId = 0L,
        spaceId = null,
        internalId = 0L,
        payload = emptyMap(),
    )

    @Test
    fun `insertMembership publishes a USER upsert carrying username and status`() {
        repo(hookProvider(available = true)).insertMembership(member(status = 1))

        assertEquals(1, events.size)
        val event = events.single()
        assertEquals(BridgeEntityType.USER, event.entityType)
        assertEquals(BridgeWritebackOperation.UPSERT, event.operation)
        assertEquals(200L, event.tenantId)
        assertEquals(77L, event.spaceId)
        assertEquals(1L, event.internalId)
        assertEquals("m-1", event.payload["membership_id"])
        assertEquals("alice", event.payload["username"])
        assertEquals(1, event.payload["status"])
    }

    @Test
    fun `updateMembership with a disabled row publishes USER disable`() {
        repo(hookProvider(available = true)).updateMembership(member(status = MembershipEntity.STATUS_DISABLED))

        assertEquals(1, events.size)
        val event = events.single()
        assertEquals(BridgeEntityType.USER, event.entityType)
        assertEquals(BridgeWritebackOperation.DISABLE, event.operation)
        assertEquals(0, event.payload["status"])
    }

    @Test
    fun `updateMembership with an active row publishes USER upsert`() {
        repo(hookProvider(available = true)).updateMembership(member(status = MembershipEntity.STATUS_ACTIVE))

        assertEquals(1, events.size)
        assertEquals(BridgeWritebackOperation.UPSERT, events.single().operation)
    }

    @Test
    fun `no hook bean means no callback`() {
        repo(hookProvider(available = false)).insertMembership(member(status = 1))

        verify(hook, never()).onEntityChanged(anyEvent())
        assertTrue(events.isEmpty())
    }
}
