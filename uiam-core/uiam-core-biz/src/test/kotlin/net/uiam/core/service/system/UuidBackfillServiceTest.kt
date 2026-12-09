package net.uiam.core.service.system

import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.never
import org.mockito.Mockito.`when`
import org.mockito.Mockito.atLeastOnce
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import java.sql.Connection
import java.sql.DatabaseMetaData
import java.sql.ResultSet
import javax.sql.DataSource
import org.springframework.jdbc.core.JdbcTemplate
import kotlin.test.assertEquals

@DisplayName("UUID 回填服务测试")
class UuidBackfillServiceTest {

    @Test
    @DisplayName("按批次回填所有空 uuid 记录")
    fun shouldBackfillNullUuidRowsInBatches() {
        val jdbcTemplate = mock(JdbcTemplate::class.java)
        mockExistingTable(jdbcTemplate, "tenant_tenants")

        `when`(
            jdbcTemplate.queryForList(
                "SELECT id FROM tenant_tenants WHERE uuid IS NULL ORDER BY id LIMIT ?",
                Long::class.java,
                2
            )
        ).thenReturn(listOf(1L, 2L))
            .thenReturn(emptyList())

        val service = UuidBackfillService(
            jdbcTemplate = jdbcTemplate,
            registry = UuidBackfillTableRegistry(listOf(UuidBackfillTable("tenant_tenants")))
        )

        val result = service.backfillAll(batchSize = 2)

        assertEquals(2, result["tenant_tenants"])
        verify(jdbcTemplate, atLeastOnce()).batchUpdate(
            eq("UPDATE tenant_tenants SET uuid = ? WHERE id = ? AND uuid IS NULL"),
            eq(listOf(1L, 2L)),
            eq(2),
            any()
        )
    }

    @Test
    @DisplayName("不存在的表应跳过 UUID 回填")
    fun shouldSkipMissingTables() {
        val jdbcTemplate = mock(JdbcTemplate::class.java)
        mockMissingTable(jdbcTemplate, "security_user_devices")

        val service = UuidBackfillService(
            jdbcTemplate = jdbcTemplate,
            registry = UuidBackfillTableRegistry(listOf(UuidBackfillTable("security_user_devices")))
        )

        val result = service.backfillAll(batchSize = 100)

        assertEquals(0, result["security_user_devices"])
        verify(jdbcTemplate, never()).queryForList(
            "SELECT id FROM security_user_devices WHERE uuid IS NULL ORDER BY id LIMIT ?",
            Long::class.java,
            100
        )
    }

    private fun mockExistingTable(jdbcTemplate: JdbcTemplate, tableName: String) {
        val dataSource = mock(DataSource::class.java)
        val connection = mock(Connection::class.java)
        val metaData = mock(DatabaseMetaData::class.java)
        val resultSet = mock(ResultSet::class.java)
        `when`(jdbcTemplate.dataSource).thenReturn(dataSource)
        `when`(dataSource.connection).thenReturn(connection)
        `when`(connection.metaData).thenReturn(metaData)
        `when`(metaData.getTables(connection.catalog, connection.schema, tableName, arrayOf("TABLE"))).thenReturn(resultSet)
        `when`(resultSet.next()).thenReturn(true)
    }

    private fun mockMissingTable(jdbcTemplate: JdbcTemplate, tableName: String) {
        val dataSource = mock(DataSource::class.java)
        val connection = mock(Connection::class.java)
        val metaData = mock(DatabaseMetaData::class.java)
        val resultSet = mock(ResultSet::class.java)
        `when`(jdbcTemplate.dataSource).thenReturn(dataSource)
        `when`(dataSource.connection).thenReturn(connection)
        `when`(connection.metaData).thenReturn(metaData)
        `when`(metaData.getTables(connection.catalog, connection.schema, tableName, arrayOf("TABLE"))).thenReturn(resultSet)
        `when`(resultSet.next()).thenReturn(false)
    }
}
