package net.uiam.authz.repository

import java.time.LocalDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.AclEntryEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * ACL 条目仓储 SQL 形状测试（多模型权限系统，jOOQ MockConnection，无活库）。
 *
 * 关键形状：热路径按 (tenant_id, resource_type, resource_uuid) + space 双分支；
 * 插入带主体与过期快照列。
 */
class AclEntryRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            return arrayOf(MockResult(0, DSL.using(SQLDialect.MYSQL).newResult()))
        }
    }

    private fun newRepo(provider: CapturingProvider) = AclEntryRepository(
        DSL.using(MockConnection(provider), SQLDialect.MYSQL),
        Mockito.mock(SnowflakeIdGenerator::class.java)
    )

    @Test
    fun `findActiveEntries scopes tenant resource and space or global`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val entries = repo.findActiveEntries(7L, 9L, "document", "u-doc-1")

        assertTrue(entries.isEmpty(), "mock 连接返回空集")
        assertEquals(1, provider.sqls.size, "只发一句 select")
        val sql = provider.sqls[0]
        assertTrue("authz_acl_entries" in sql, "查 ACL 条目表")
        assertTrue("resource_type = ?" in sql && "resource_uuid = ?" in sql, "按资源定位")
        assertTrue("tenant_id = ?" in sql, "带租户谓词")
        assertTrue("deleted_at is null" in sql, "排除软删")
        assertTrue("space_id is null" in sql, "含租户全局条目分支")
    }

    @Test
    fun `insert carries subject and expiry snapshot`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val expires = LocalDateTime.of(2026, 12, 31, 23, 59)
        val entity = AclEntryEntity(
            tenantId = 7L,
            spaceId = 9L,
            resourceType = "document",
            resourceUuid = "u-doc-1",
            subjectType = "USER",
            subjectId = 42L,
            action = "doc:*",
            effect = "PERMIT",
            expiresAt = expires,
            createdBy = 42L,
            updatedBy = 42L,
        )
        val created = repo.insert(entity)

        assertEquals(1, provider.sqls.size, "只发一句 insert")
        val sql = provider.sqls[0]
        assertTrue("insert into authz_acl_entries" in sql)
        assertTrue("subject_type" in sql && "subject_id" in sql, "主体字段齐全")
        assertTrue("expires_at" in sql, "过期时间落列")
        assertEquals(expires, created.expiresAt)
        assertTrue(created.id != null && created.uuid != null, "仓储生成 id/uuid")
    }

    @Test
    fun `update guards on id and not deleted`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.update(
            AclEntryEntity(
                id = 31L,
                action = "doc:read",
                effect = "DENY",
                updatedBy = 42L,
            )
        )

        assertEquals(1, provider.sqls.size)
        val sql = provider.sqls[0]
        assertTrue(sql.startsWith("update authz_acl_entries"))
        assertTrue("id = ?" in sql, "按 id 更新")
        assertTrue("deleted_at is null" in sql, "守卫未删除行")
    }
}
