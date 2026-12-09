package net.uiam.agent.domain.model

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AgentBoundaryTest {

    @Test
    fun `mergeTighter enforces union of restrictions and tighter classification`() {
        val template = AgentBoundary(
            deniedActions = setOf("delete:tenant"),
            requiresApprovalFor = setOf("refund:*"),
            maxDataClassification = "CONFIDENTIAL"
        )
        val override = AgentBoundary(
            deniedActions = setOf("export:*"),
            requiresApprovalFor = setOf("transfer:funds"),
            maxDataClassification = "INTERNAL"
        )
        val merged = AgentBoundary.mergeTighter(template, override)
        assertEquals(setOf("delete:tenant", "export:*"), merged.deniedActions)
        assertEquals(setOf("refund:*", "transfer:funds"), merged.requiresApprovalFor)
        assertEquals("INTERNAL", merged.maxDataClassification)
        assertTrue(merged.isActionDenied("delete:tenant"))
        assertTrue(merged.isActionDenied("export:users"))
        assertFalse(merged.isActionDenied("read:orders"))
        assertTrue(merged.requiresApproval("refund:order"))
        assertTrue(merged.requiresApproval("transfer:funds"))
    }

    @Test
    fun `mergeTighter prevents override from loosening template max_data_classification`() {
        val template = AgentBoundary(maxDataClassification = "INTERNAL")
        val override = AgentBoundary(maxDataClassification = "RESTRICTED")
        val merged = AgentBoundary.mergeTighter(template, override)
        assertEquals("INTERNAL", merged.maxDataClassification)
    }

    @Test
    fun `mergeTighter keeps the stricter max_data_scope`() {
        val merged = AgentBoundary.mergeTighter(
            AgentBoundary(maxDataScope = "dept_and_sub"),
            AgentBoundary(maxDataScope = "self")
        )
        assertEquals("self", merged.maxDataScope)
    }

    @Test
    fun `mergeTighter intersects allowed_org_uuids when both present`() {
        val merged = AgentBoundary.mergeTighter(
            AgentBoundary(allowedOrgUuids = setOf("o1", "o2")),
            AgentBoundary(allowedOrgUuids = setOf("o2", "o3"))
        )
        assertEquals(setOf("o2"), merged.allowedOrgUuids)
    }

    @Test
    fun `mergeTighter keeps the single side when only one restricts`() {
        val orgKeptFromTemplate = AgentBoundary.mergeTighter(
            AgentBoundary(allowedOrgUuids = setOf("o1", "o2")),
            AgentBoundary()
        )
        assertEquals(setOf("o1", "o2"), orgKeptFromTemplate.allowedOrgUuids)

        val orgKeptFromOverride = AgentBoundary.mergeTighter(
            AgentBoundary(),
            AgentBoundary(allowedOrgUuids = setOf("o3"))
        )
        assertEquals(setOf("o3"), orgKeptFromOverride.allowedOrgUuids)

        val scopeKeptFromTemplate = AgentBoundary.mergeTighter(
            AgentBoundary(maxDataScope = "dept_only"),
            AgentBoundary()
        )
        assertEquals("dept_only", scopeKeptFromTemplate.maxDataScope)

        val scopeKeptFromOverride = AgentBoundary.mergeTighter(
            AgentBoundary(),
            AgentBoundary(maxDataScope = "self")
        )
        assertEquals("self", scopeKeptFromOverride.maxDataScope)
    }

    @Test
    fun `fromJson reads snake_case data scope fields`() {
        val boundary = AgentBoundary.fromJson(
            """{"max_data_scope":"dept_and_sub","allowed_org_uuids":["o1","o2"]}"""
        )
        assertEquals("dept_and_sub", boundary?.maxDataScope)
        assertEquals(setOf("o1", "o2"), boundary?.allowedOrgUuids)
    }

    @Test
    fun `tightenDataScope fails closed on illegal scope values`() {
        // (a) 非空白非法值 vs 合法值 → self（fail-closed，绝不取非法一侧或合法另一侧）
        assertEquals("self", AgentBoundary.tightenDataScope("dept-only", "dept_and_sub"))
        assertEquals("self", AgentBoundary.tightenDataScope("dept_and_sub", "dept-only"))
        // (b) 非空白非法值 vs null → self
        assertEquals("self", AgentBoundary.tightenDataScope("dept-only", null))
        assertEquals("self", AgentBoundary.tightenDataScope(null, "dept-only"))
        // (c) 双方均非法 → self
        assertEquals("self", AgentBoundary.tightenDataScope("dept-only", "alll"))
        // (d) null/空白 = 未设置 → 取另一侧合法值（既有行为不变）
        assertEquals("dept_only", AgentBoundary.tightenDataScope(null, "dept_only"))
        assertEquals("dept_only", AgentBoundary.tightenDataScope("   ", "dept_only"))
        assertEquals("self", AgentBoundary.tightenDataScope("self", null))
        // 合法值大小写/空白不敏感查找不变
        assertEquals("SELF", AgentBoundary.tightenDataScope("SELF", "self"))
        assertEquals("self", AgentBoundary.tightenDataScope(" self ", "all"))
    }

    @Test
    fun `mergeTighter fails closed when a data scope is illegal`() {
        val merged = AgentBoundary.mergeTighter(
            AgentBoundary(maxDataScope = "dept-only"),
            AgentBoundary(maxDataScope = "dept_and_sub")
        )
        assertEquals("self", merged.maxDataScope)
    }

    @Test
    fun `mergeTighter fails closed when a data classification is illegal`() {
        // (a) 非空白非法 cap vs 合法 cap → 最严密级（fail-closed，绝不取非法一侧或合法另一侧）
        assertEquals(
            AgentBoundary.CLASSIFICATION_FAIL_CLOSED,
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "TOP_SECRET"),
                AgentBoundary(maxDataClassification = "CONFIDENTIAL")
            ).maxDataClassification
        )
        assertEquals(
            AgentBoundary.CLASSIFICATION_FAIL_CLOSED,
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "CONFIDENTIAL"),
                AgentBoundary(maxDataClassification = "top_secret")
            ).maxDataClassification
        )
        // (b) 非空白非法 cap vs 未设置 → 最严密级（非法 cap 不得静默变成「无上限」原样透传）
        assertEquals(
            AgentBoundary.CLASSIFICATION_FAIL_CLOSED,
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "TOP_SECRET"),
                AgentBoundary()
            ).maxDataClassification
        )
        // (c) 双方均非法 → 最严密级
        assertEquals(
            AgentBoundary.CLASSIFICATION_FAIL_CLOSED,
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "TOP_SECRET"),
                AgentBoundary(maxDataClassification = "ULTRA")
            ).maxDataClassification
        )
    }

    @Test
    fun `mergeTighter keeps blank or absent classification as no cap`() {
        // null/空白 = 未设置（既有语义不变）：取另一侧合法值
        assertEquals(
            "CONFIDENTIAL",
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = null),
                AgentBoundary(maxDataClassification = "CONFIDENTIAL")
            ).maxDataClassification
        )
        assertEquals(
            "CONFIDENTIAL",
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "   "),
                AgentBoundary(maxDataClassification = "CONFIDENTIAL")
            ).maxDataClassification
        )
        // 合法值大小写不敏感查找不变（保留原值形态）
        assertEquals(
            "internal",
            AgentBoundary.mergeTighter(
                AgentBoundary(maxDataClassification = "internal"),
                AgentBoundary(maxDataClassification = "CONFIDENTIAL")
            ).maxDataClassification
        )
    }
}
