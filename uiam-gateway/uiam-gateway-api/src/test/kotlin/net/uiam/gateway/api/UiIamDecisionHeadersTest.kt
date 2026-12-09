package net.uiam.gateway.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class UiIamDecisionHeadersTest {
    @Test
    fun `all headers are lowercase x-uiam prefixed and ordered`() {
        val all = UiIamDecisionHeaders.ALL
        assertEquals(9, all.size)
        assertTrue(all.all { it.startsWith("x-uiam-") && it == it.lowercase() })
        assertEquals(UiIamDecisionHeaders.DECISION_ID, all.first())
        // 全序锁定：allowed_upstream_headers 白名单的输出顺序即此顺序（spec §5.4 + Agent-first 扩展）
        assertEquals(
            listOf(
                UiIamDecisionHeaders.DECISION_ID,
                UiIamDecisionHeaders.TENANT,
                UiIamDecisionHeaders.SUBJECT,
                UiIamDecisionHeaders.PRINCIPAL_TYPE,
                UiIamDecisionHeaders.ACTOR,
                UiIamDecisionHeaders.ACT_CHAIN,
                UiIamDecisionHeaders.AGENT_ID,
                UiIamDecisionHeaders.AUTONOMY_LEVEL,
                UiIamDecisionHeaders.DELEGATION_MODE,
            ),
            all,
        )
    }
}
