package net.uiam.server.liquibase

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * 17-authn-flow 种子契约（spec §四）：
 * 双 changeSet（mysql INSERT IGNORE / pg ON CONFLICT）；
 * default-authentication flow（system）+ identification/mfa_validate/tenant_selection 三 stage
 * + builtin-require-mfa（user.mfaEnabled）与 builtin-has-tenant-candidates（flow.tenantCandidates > 1）两策略。
 */
class FlowSeedContractTest {

    private val seed: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")!!
        .let { Path.of(it.toURI()).parent }
        .resolve("data/17-init-authn-flows.yaml")

    private val text by lazy { seed.toFile().readText() }

    @Test
    fun `dual dialect changesets present`() {
        assertTrue(text.contains("id: data-authn-flow-init-mysql"))
        assertTrue(text.contains("id: data-authn-flow-init-pg"))
        assertTrue(text.contains("INSERT IGNORE INTO authn_flows"))
        assertTrue(text.contains("ON CONFLICT (slug) DO NOTHING") || text.contains("ON CONFLICT DO NOTHING"))
    }

    @Test
    fun `default flow and builtin policies seeded`() {
        assertTrue(text.contains("default-authentication"))
        assertTrue(text.contains("user.mfaEnabled"))
        assertTrue(text.contains("flow.tenantCandidates &gt; 1") || text.contains("flow.tenantCandidates > 1"))
    }

    @Test
    fun `booleans use dialect literals`() {
        val mysql = text.substringAfter("data-authn-flow-init-mysql").substringBefore("data-authn-flow-init-pg")
        val pg = text.substringAfter("data-authn-flow-init-pg")
        assertTrue(!Regex("TRUE|FALSE").containsMatchIn(mysql), "mysql 段禁 TRUE/FALSE 字面量")
        // 首字符类含 0-9：避免把固定种子 id 字面量（如 9001770000000000001）中的 1 误判为布尔
        assertTrue(!Regex("[^a-zA-Z_(0-9]1[^0-9.]").containsMatchIn(pg.substringAfter("VALUES").take(200)), "pg 段布尔建议 TRUE/FALSE")
    }

    /**
     * stage 绑定顺序（终审 C1b 修订）：identification@10 → tenant_selection@20 →
     * mfa_validate@30——多命中用户在选择后过 REQUIRE user.mfaEnabled（user id 已随
     * TENANT_SELECTED 回填），与 legacy 选择后强制补验等价；单租户用户选择段被
     * flow.tenantCandidates > 1 跳过，行为不变。双库段都必须是同一顺序。
     */
    @Test
    fun `stage order is identification - tenant selection - mfa validate`() {
        val mysql = text.substringAfter("data-authn-flow-init-mysql").substringBefore("data-authn-flow-init-pg")
        val pg = text.substringAfter("data-authn-flow-init-pg")
        for (segment in listOf(mysql, pg)) {
            assertTrue(
                Regex("9001770000000000011,\\s*10,").containsMatchIn(segment),
                "identification binding 必须是 order_num 10",
            )
            assertTrue(
                Regex("9001770000000000013,\\s*20,").containsMatchIn(segment),
                "tenant_selection binding 必须是 order_num 20",
            )
            assertTrue(
                Regex("9001770000000000012,\\s*30,").containsMatchIn(segment),
                "mfa_validate binding 必须是 order_num 30",
            )
        }
    }
}
