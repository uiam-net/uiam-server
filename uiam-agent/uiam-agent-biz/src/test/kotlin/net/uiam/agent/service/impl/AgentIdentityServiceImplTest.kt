package net.uiam.agent.service.impl

import org.jooq.exception.DataAccessException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when` as whenever
import org.mockito.Mockito.verify
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.req.RegisterAgentIdentityReq
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * [AgentIdentityServiceImpl] 单元测试（M1 手工登记 + 生命周期流转）。
 *
 * 仓储用原生 Mockito mock；租户上下文用 [RequestContext] ThreadLocal 注入。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
@DisplayName("AgentIdentityService - AIC 登记（GB/Z 185.2/185.3）")
class AgentIdentityServiceImplTest {

    private val repository: AgentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
    private val service = AgentIdentityServiceImpl(repository)

    /** ACPs-spec-AIC v02.01 规范示例（实体 AIC，校验码在 0000~1EKF 值域内） */
    private val entityAic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4"

    /** 与 entityAic 同 L1~L8 的本体 AIC（L9=0） */
    private val ontologyAic = "1.2.156.3088.1.1.34C2.478BDF.0.1EKF"

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(1L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun req(
        aic: String = entityAic,
        applicationId: String = "app-uuid",
        ontologyAic: String? = null
    ) = RegisterAgentIdentityReq(
        aic = aic,
        applicationId = applicationId,
        ontologyAic = ontologyAic
    )

    private fun existingEntity(
        status: String = AgentIdentityEntity.STATUS_REGISTERED,
        deletedAt: OffsetDateTime? = null
    ) = AgentIdentityEntity(
        id = 99L,
        uuid = "reg-uuid",
        tenantId = 1L,
        applicationId = 42L,
        aic = entityAic,
        aicType = "ENTITY",
        aicStatus = status,
        deletedAt = deletedAt
    )

    // Mockito 的 any() 在注册匹配器后返回 null，直接传给 Kotlin 非空参数会抛
    // "must not be null" NPE —— 用 elvis 提供非空占位值（匹配以已注册 matcher 为准，
    // 实参被 Mockito 忽略），语义等价 mockito-kotlin 的 any()（仓库不引 mockito-kotlin，
    // 同 AttributeServiceImplTest 裁定）。
    private fun anyEntity(): AgentIdentityEntity =
        org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: AgentIdentityEntity()

    @Nested
    @DisplayName("登记（register）")
    inner class Register {

        @Test
        fun `合法实体 AIC 登记成功且类型与签发方自动解析`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            val resp = service.register(req())

            assertEquals(entityAic, resp.aic)
            assertEquals("ENTITY", resp.aicType)
            assertEquals("REGISTERED", resp.aicStatus)
            // 签发方缺省取 L6（ARSP 序号）
            assertEquals("1", resp.aicIssuer)
            assertEquals("MANUAL", resp.source)
            assertEquals("app-uuid", resp.applicationId)

            val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(repository).insert(captor.capture() ?: AgentIdentityEntity())
            assertEquals(42L, captor.value.applicationId)
            assertEquals(entityAic, captor.value.aic)
        }

        @Test
        fun `登记时小写 AIC 规范化为大写`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            val resp = service.register(req(aic = entityAic.lowercase()))
            assertEquals(entityAic, resp.aic)
        }

        @Test
        fun `非法 AIC 结构被拒绝`() {
            val ex = assertThrows<ProblemException> { service.register(req(aic = "garbage")) }
            assertTrue(ex.message!!.contains("格式非法"))
        }

        @Test
        fun `应用不存在被拒绝`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(null)
            assertThrows<ProblemException> { service.register(req()) }
        }

        @Test
        fun `同租户已有未删除登记被拒绝`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(existingEntity())
            val ex = assertThrows<ProblemException> { service.register(req()) }
            assertTrue(ex.message!!.contains("已登记"))
        }

        @Test
        fun `同租户软删登记走复活语义`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            val deleted = existingEntity(deletedAt = OffsetDateTime.now())
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(deleted)

            val resp = service.register(req())

            assertEquals("REGISTERED", resp.aicStatus)
            assertEquals("reg-uuid", resp.id)
            verify(repository).update(deleted)
            verify(repository, Mockito.never()).insert(anyEntity())
        }

        @Test
        fun `唯一约束冲突（跨租户撞码）映射为业务错误`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)
            whenever(repository.insert(anyEntity())).thenThrow(
                DataAccessException("SQL exception: Duplicate entry for key 'uk_agent_identities_aic'")
            )

            val ex = assertThrows<ProblemException> { service.register(req()) }
            assertTrue(ex.message!!.contains("其他租户"))
        }

        @Test
        fun `其他数据访问异常不吞掉`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)
            whenever(repository.insert(anyEntity())).thenThrow(DataAccessException("connection refused"))

            assertThrows<DataAccessException> { service.register(req()) }
        }

        @Test
        fun `本体 AIC 与实体 AIC 码段不一致被拒绝`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            val mismatchedOntology = "1.2.156.3088.1.1.34C2.999999.0.1EKF"
            val ex = assertThrows<ProblemException> {
                service.register(req(ontologyAic = mismatchedOntology))
            }
            assertTrue(ex.message!!.contains("不一致"))
        }

        @Test
        fun `本体 AIC 非本体类型（L9≠0）被拒绝`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            val ex = assertThrows<ProblemException> {
                service.register(req(ontologyAic = entityAic))
            }
            assertTrue(ex.message!!.contains("L9"))
        }

        @Test
        fun `合法本体 AIC 归属校验通过`() {
            whenever(repository.applicationIdByUuid("app-uuid")).thenReturn(42L)
            whenever(repository.findByAicAnyState(1L, entityAic)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            val resp = service.register(req(ontologyAic = ontologyAic))
            assertEquals(ontologyAic, resp.ontologyAic)
        }
    }

    @Nested
    @DisplayName("生命周期（GB/Z 185.3 账户语义）")
    inner class Lifecycle {

        @Test
        fun `锁定 REGISTERED 登记成功`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())
            whenever(repository.applicationUuidById(42L)).thenReturn("app-uuid")

            val resp = service.suspend("reg-uuid")
            assertEquals("SUSPENDED", resp?.aicStatus)
            verify(repository).updateStatus(99L, "SUSPENDED", null, null)
        }

        @Test
        fun `已注销的登记不可锁定`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(
                existingEntity(status = AgentIdentityEntity.STATUS_REVOKED)
            )
            assertThrows<ProblemException> { service.suspend("reg-uuid") }
        }

        @Test
        fun `解锁仅限 SUSPENDED 状态`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(
                existingEntity(status = AgentIdentityEntity.STATUS_SUSPENDED)
            )
            val resp = service.resume("reg-uuid")
            assertEquals("REGISTERED", resp?.aicStatus)
        }

        @Test
        fun `未锁定的登记不可解锁`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())
            assertThrows<ProblemException> { service.resume("reg-uuid") }
        }

        @Test
        fun `注销登记记录注销时间`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())
            whenever(repository.applicationUuidById(42L)).thenReturn("app-uuid")

            val resp = service.revoke("reg-uuid")
            assertEquals("REVOKED", resp?.aicStatus)
            assertNotNull(resp?.revokedAt)
            // captor 不能与裸值混用（all-or-none），全部参数用 captor 捕获
            val idCaptor = ArgumentCaptor.forClass(Long::class.java)
            val statusCaptor = ArgumentCaptor.forClass(String::class.java)
            val revokedAtCaptor = ArgumentCaptor.forClass(OffsetDateTime::class.java)
            val userCaptor = ArgumentCaptor.forClass(Long::class.java)
            verify(repository).updateStatus(
                idCaptor.capture() ?: 0L,
                statusCaptor.capture() ?: "",
                revokedAtCaptor.capture(),
                userCaptor.capture()
            )
            assertEquals(99L, idCaptor.value)
            assertEquals("REVOKED", statusCaptor.value)
            assertNotNull(revokedAtCaptor.value)
        }

        @Test
        fun `重复注销被拒绝`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(
                existingEntity(status = AgentIdentityEntity.STATUS_REVOKED)
            )
            assertThrows<ProblemException> { service.revoke("reg-uuid") }
        }

        @Test
        fun `登记不存在时生命周期操作返回 404 语义错误`() {
            whenever(repository.findByUuid("missing")).thenReturn(null)
            assertThrows<ProblemException> { service.suspend("missing") }
            assertThrows<ProblemException> { service.resume("missing") }
            assertThrows<ProblemException> { service.revoke("missing") }
        }
    }

    @Nested
    @DisplayName("AIC 生命周期事件发布（Task 9：agent.aic-registered / agent.aic-revoked）")
    inner class LifecycleEvents {

        private val eventPublisher: ApplicationEventPublisher =
            Mockito.mock(ApplicationEventPublisher::class.java)

        /** link 传 null 隔离 syncFromAic 联动，只验证本类 AIC 侧发布点 */
        private val notifyingService = AgentIdentityServiceImpl(repository, null, eventPublisher)

        private fun plainLifecycleEvent(): AgentLifecycleEvent =
            AgentLifecycleEvent("agent.aic-registered", "", null, 1L, null, 0L, null, null)

        @Test
        fun `注销流转发布 agent-aic-revoked 事件`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())

            notifyingService.revoke("reg-uuid")

            val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
            verify(eventPublisher).publishEvent(eventCaptor.capture() ?: plainLifecycleEvent())
            val event = eventCaptor.value
            assertEquals("agent.aic-revoked", event.eventType)
            assertEquals("reg-uuid", event.agentId)
            assertEquals(1L, event.tenantId)
        }

        @Test
        fun `解锁流转（恢复 REGISTERED）发布 agent-aic-registered 事件`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(
                existingEntity(status = AgentIdentityEntity.STATUS_SUSPENDED)
            )

            notifyingService.resume("reg-uuid")

            val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
            verify(eventPublisher).publishEvent(eventCaptor.capture() ?: plainLifecycleEvent())
            assertEquals("agent.aic-registered", eventCaptor.value.eventType)
        }

        @Test
        fun `锁定流转不单发事件（agent 侧语义由 syncFromAic 的 agent-suspended 承载）`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())

            notifyingService.suspend("reg-uuid")

            Mockito.verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `事件对象不含敏感凭据字段`() {
            whenever(repository.findByUuid("reg-uuid")).thenReturn(existingEntity())

            notifyingService.revoke("reg-uuid")

            val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
            verify(eventPublisher).publishEvent(eventCaptor.capture() ?: plainLifecycleEvent())
            assertTrue(!eventCaptor.value.toString().contains("secret", ignoreCase = true))
        }
    }
}
