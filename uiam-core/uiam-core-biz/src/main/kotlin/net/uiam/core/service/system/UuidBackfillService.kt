package net.uiam.core.service.system

import org.slf4j.LoggerFactory
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.stereotype.Service
import tech.zhenbei.unilibs.common.util.id.UuidUtils

@Service
class UuidBackfillService(
    private val jdbcTemplate: JdbcTemplate,
    private val registry: UuidBackfillTableRegistry = UuidBackfillTableRegistry()
) {

    private val logger = LoggerFactory.getLogger(UuidBackfillService::class.java)

    fun backfillAll(batchSize: Int): Map<String, Int> {
        require(batchSize > 0) { "batchSize must be greater than 0" }

        return registry.tables.associate { table ->
            table.tableName to if (tableExists(table.tableName)) {
                backfillTable(table.tableName, batchSize)
            } else {
                logger.info("UUID backfill skipped missing table {}", table.tableName)
                0
            }
        }
    }

    fun backfillTable(tableName: String, batchSize: Int): Int {
        require(batchSize > 0) { "batchSize must be greater than 0" }

        var updated = 0

        while (true) {
            val ids = jdbcTemplate.queryForList(
                "SELECT id FROM $tableName WHERE uuid IS NULL ORDER BY id LIMIT ?",
                Long::class.java,
                batchSize
            ).filterNotNull()

            if (ids.isEmpty()) {
                return updated
            }

            jdbcTemplate.batchUpdate(
                "UPDATE $tableName SET uuid = ? WHERE id = ? AND uuid IS NULL",
                ids,
                ids.size
            ) { ps, id ->
                ps.setString(1, UuidUtils.generateV7())
                ps.setLong(2, id)
            }

            updated += ids.size
            logger.info("UUID backfill updated {} rows in {}", updated, tableName)
        }
    }

    private fun tableExists(tableName: String): Boolean {
        val dataSource = jdbcTemplate.dataSource ?: return false
        dataSource.connection.use { connection ->
            connection.metaData.getTables(connection.catalog, connection.schema, tableName, arrayOf("TABLE")).use { tables ->
                return tables.next()
            }
        }
    }
}
