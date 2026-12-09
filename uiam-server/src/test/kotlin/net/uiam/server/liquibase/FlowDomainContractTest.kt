package net.uiam.server.liquibase

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * 17-authn-flow 域结构契约（spec 2026-09-19 §四）：
 * 6 文件一表一 changeSet；master 在 99-data-init 前 include 17-authn-flow；
 * 每表带 id(BIGINT 主键)+uuid+tenant_id+审计列；authn_flows 有 uk(tenant_id, slug)。
 */
class FlowDomainContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    private val domainDir = root.resolve("migrations/19-authn-flow")

    private val expectedFiles = listOf(
        "001-authn-flows-create.yaml",
        "002-authn-stages-create.yaml",
        "003-authn-flow-stage-bindings-create.yaml",
        "004-authn-policies-create.yaml",
        "005-authn-flow-policy-bindings-create.yaml",
        "006-authn-app-flow-bindings-create.yaml",
    )

    @Test
    fun `domain has six table files`() {
        expectedFiles.forEach { assertTrue(domainDir.resolve(it).toFile().exists(), "missing $it") }
    }

    @Test
    fun `master includes flow domain before data-init`() {
        val master = root.resolve("db.changelog-master.yaml").toFile().readText()
        val flowIdx = master.indexOf("indexes/19-authn-flow.yaml")
        val dataIdx = master.indexOf("indexes/99-data-init.yaml")
        assertTrue(flowIdx in 0 until dataIdx, "19-authn-flow 必须在 99-data-init 之前 include")
    }

    @Test
    fun `every table file carries uuid property and tenant_id column`() {
        expectedFiles.forEach { name ->
            val text = domainDir.resolve(name).toFile().readText()
            assertTrue(text.contains("uuid.type"), "$name 缺 uuid 双库 property")
            assertTrue(text.contains("name: tenant_id"), "$name 缺 tenant_id 列")
            assertTrue(text.contains("name: uuid"), "$name 缺 uuid 列")
        }
    }

    @Test
    fun `flows table has tenant slug unique constraint`() {
        val text = domainDir.resolve("001-authn-flows-create.yaml").toFile().readText()
        assertTrue(text.contains("uk_authn_flows_tenant_slug"), "缺 uk_authn_flows_tenant_slug")
    }
}
