package net.uiam.authn.service.impl

import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.jooq.impl.DSL
import org.jooq.SQLDialect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.db.tables.AuthnOauth2Authorizations
import java.time.LocalDateTime

/**
 * 过期授权记录清理任务单测（integration-scenarios 005/085）：
 * 删除条件必须覆盖全部六类令牌过期时间（NULL 视为 epoch），
 * 且 SQL 保持 MySQL/PG 双方言可移植（nvl→ifnull/coalesce，无方言专属语法）。
 */
class OAuth2AuthorizationCleanupJobTest {

    /** 捕获执行语句；DELETE 返回受影响行数可配置 */
    private class CapturingProvider(var affected: Int = 5) : MockDataProvider {
        val statements = mutableListOf<String>()
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            statements += ctx.sql().trim().lowercase()
            return arrayOf(MockResult(affected, null))
        }
    }

    @Test
    fun `purge deletes only fully expired authorizations with portable sql`() {
        val provider = CapturingProvider(affected = 5)
        val dsl = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        val job = OAuth2AuthorizationCleanupJob(dsl)

        val purged = job.purge(LocalDateTime.of(2026, 9, 2, 3, 40))

        assertEquals(5, purged, "受影响行数透传")
        val sql = provider.statements.single()
        assertTrue(sql.startsWith("delete"), "必须是 DELETE: $sql")
        assertTrue(sql.contains(AuthnOauth2Authorizations.AUTHN_OAUTH2_AUTHORIZATIONS.name.lowercase()), "目标表正确")
        // 六类令牌过期列全部参与条件（nvl/ifnull 双写 NULL 兜底）
        listOf(
            "authorization_code_expires_at",
            "access_token_expires_at",
            "oidc_id_token_expires_at",
            "refresh_token_expires_at",
            "user_code_expires_at",
            "device_code_expires_at"
        ).forEach { col ->
            assertTrue(sql.contains(col), "条件需含 $col: $sql")
        }
        assertTrue(sql.contains("ifnull") || sql.contains("coalesce"), "NULL 兜底用可移植函数: $sql")
        // 分批：id IN (select ... limit ?)，避免单事务巨删
        assertTrue(sql.contains(" in (") && sql.contains("limit"), "分批子查询删除: $sql")
    }

    @Test
    fun `purge renders coalesce on postgresql dialect`() {
        val provider = CapturingProvider(affected = 0)
        val dsl = DSL.using(MockConnection(provider), SQLDialect.POSTGRES)
        val job = OAuth2AuthorizationCleanupJob(dsl)

        job.purge(LocalDateTime.now())

        val sql = provider.statements.single()
        assertTrue(sql.contains("coalesce"), "PG 方言渲染 coalesce: $sql")
    }
}
