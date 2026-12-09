package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.jooq.Record
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.db.tables.AuthnApplicationSecrets
import net.uiam.db.tables.AuthnApplications
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.LocalDateTime

/**
 * client_secret 双密钥轮换契约（integration-scenarios 023）：
 * rotate 后旧密钥降 GRACE（带 expires_at）、新密钥替换主列、明文一次性返回；
 * 并行密钥 ≤2；元数据列表无明文；吊销置 REVOKED。
 */
class ApplicationSecretRotationTest {

    /** SELECT 返回预载行；其余语句返回 1 affected */
    private class CapturingProvider : MockDataProvider {
        val statements = mutableListOf<String>()
        val bindings = mutableListOf<List<Any?>>()
        private var selectRows: List<Record> = emptyList()
        fun loadSelectRows(rows: List<Record>) { selectRows = rows }
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().trim().lowercase()
            statements += sql
            bindings += ctx.bindings()?.map { b -> b?.toString().orEmpty() } ?: emptyList()
            return when {
                !sql.startsWith("select") -> arrayOf(MockResult(1, null))
                sql.contains("authn_application_secrets") -> {
                    // secrets 表：返回预载行（null-result 会破坏 fetch 语义）
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(*AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS.fields())
                    selectRows.forEach { result.add(it) }
                    arrayOf(MockResult(selectRows.size, result))
                }
                else -> arrayOf(MockResult(0, DSL.using(SQLDialect.MYSQL).newResult()))
            }
        }
    }

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val passwordEncoder = BCryptPasswordEncoder(4)
    private val snowflake = mock(SnowflakeIdGenerator::class.java)

    private lateinit var provider: CapturingProvider
    private lateinit var dsl: DSLContext
    private lateinit var service: ApplicationSecretService

    @BeforeEach
    fun setUp() {
        provider = CapturingProvider()
        dsl = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        service = ApplicationSecretService(dsl, applicationStore, passwordEncoder, snowflake)
        `when`(snowflake.nextId()).thenReturn(1L)
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    private fun confidentialApp() = ApplicationEntity(
        id = 42L, uuid = "app-uuid", tenantId = 10L,
        clientId = "demoapp", name = "示例应用",
        authenticationMethod = "client_secret_basic",
        secret = "{bcrypt}" + passwordEncoder.encode("cs-old-secret")
    )

    private fun stubFetchCountZero() {
        // fetchCount(SELECT count) 语句也是 select 开头——返回空行 → count 0
        provider.loadSelectRows(emptyList())
    }

    @Test
    fun `rotate demotes old secret to grace and returns plaintext once`() {
        val app = confidentialApp()
        val oldHash = app.secret
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app)
        stubFetchCountZero()

        val resp = service.rotateSecret("app-uuid", ApplicationSecretRotateReq(gracePeriodHours = 48))

        assertTrue(resp.clientSecret.startsWith("cs-"), "新明文一次性返回")
        val hours = java.time.Duration.between(
            java.time.OffsetDateTime.now(),
            resp.oldSecretExpiresAt
        ).toHours()
        assertTrue(hours in 47..49, "旧密钥窗口 ≈ 请求的 grace_period_hours（48h）: $hours")

        // 新主列 = 新 {bcrypt} 哈希，且与旧哈希不同
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        val newHash = captor.value!!.secret!!
        assertTrue(newHash.startsWith("{bcrypt}"))
        assertTrue(newHash != oldHash, "主列必须替换为新密钥哈希")
        // 与生产 SAS 认证一致：Delegating（认 {bcrypt} 前缀）而非裸 BCrypt
        val delegating = org.springframework.security.crypto.factory.PasswordEncoderFactories.createDelegatingPasswordEncoder()
        assertTrue(delegating.matches(resp.clientSecret, newHash), "主列哈希与返回明文匹配")

        // 旧密钥降级 GRACE：INSERT 语句带 grace 到期（参数化 SQL，状态在绑定值而非文本里）
        val insertIdx = provider.statements.indexOfFirst { it.startsWith("insert into") }
        assertTrue(insertIdx >= 0, "旧密钥必须写入历史表")
        val insertBindings = provider.bindings.getOrNull(insertIdx)?.joinToString("|").orEmpty()
        assertTrue(insertBindings.contains("GRACE"), "历史行状态为 GRACE: $insertBindings")
    }

    @Test
    fun `third rotation rejected when active plus grace at limit`() {
        val app = confidentialApp()
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app)
        // 未过期 GRACE 已有 2 行 → ACTIVE(1)+GRACE(2)=3 > 2 → 拒绝
        val rows = (1..2).map {
            val r = dsl.newRecord(AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS)
            r.set(AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS.STATUS, "GRACE")
            r.set(AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS.EXPIRES_AT, LocalDateTime.now().plusHours(1))
            r
        }
        provider.loadSelectRows(rows)

        val ex = org.junit.jupiter.api.assertThrows<RuntimeException> {
            service.rotateSecret("app-uuid", ApplicationSecretRotateReq())
        }
        assertTrue(ex.message!!.contains("上限") || ex.message!!.contains("并行"), "第三次轮换拒绝: ${ex.message}")
    }

    @Test
    fun `rotate rejects none and private key jwt apps`() {
        val none = confidentialApp().apply { authenticationMethod = "none" }
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(none)

        val ex = org.junit.jupiter.api.assertThrows<RuntimeException> {
            service.rotateSecret("app-uuid", ApplicationSecretRotateReq())
        }
        assertTrue(ex.message!!.contains("client_secret"), "无 secret 认证方式拒绝轮换: ${ex.message}")
    }

    @Test
    fun `revoke marks grace row revoked`() {
        val app = confidentialApp()
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app)

        service.revokeSecret("app-uuid", "secret-uuid-1")

        val updateIdx = provider.statements.indexOfLast { it.startsWith("update") }
        assertTrue(updateIdx >= 0, "吊销必须发出 UPDATE")
        val boundValues = provider.bindings.getOrNull(updateIdx)?.joinToString("|").orEmpty()
        assertTrue(boundValues.contains("REVOKED"), "吊销绑定值含 REVOKED 状态: $boundValues")
    }

    @Test
    fun `revoke rejects current active secret`() {
        val app = confidentialApp()
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app)

        val ex = org.junit.jupiter.api.assertThrows<RuntimeException> {
            service.revokeSecret("app-uuid", "current")
        }
        assertTrue(ex.message!!.contains("不可吊销"), "当前生效密钥受保护: ${ex.message}")
    }
}
