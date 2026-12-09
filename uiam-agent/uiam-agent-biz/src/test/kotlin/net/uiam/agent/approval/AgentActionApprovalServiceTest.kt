package net.uiam.agent.approval

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.agent.approval.repository.AgentActionApprovalRecord
import net.uiam.agent.approval.repository.AgentActionApprovalRepository
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateVerifyResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

class AgentActionApprovalServiceTest {

    private val repo = Mockito.mock(AgentActionApprovalRepository::class.java)
    private val service = AgentActionApprovalService(repo)

    private fun <T> kEq(value: T): T {
        Mockito.eq(value)
        return value
    }

    private fun kAnyString(): String = Mockito.anyString() ?: ""
    private fun kAnyLocalDateTime(): LocalDateTime = Mockito.any(LocalDateTime::class.java) ?: LocalDateTime.now()

    @Test
    fun `canonicalSha256 is key-order independent and summarizeArgs redacts secrets`() {
        val h1 = service.canonicalSha256(mapOf("b" to 2, "a" to 1))
        val h2 = service.canonicalSha256(mapOf("a" to 1, "b" to 2))
        assertEquals(h1, h2)

        val summary = service.summarizeArgs(mapOf("amount" to 100, "api_key" to "sk-live-secret"))
        assertNotNull(summary)
        assertFalse(summary!!.contains("sk-live-secret"))
        assertTrue(summary.contains("***"))
    }

    @Test
    fun `SoD blocks self-approval and mandate binds toolName and canonical args hash`() {
        val pending = AgentActionApprovalRecord(
            id = 100L,
            uuid = "appr-1",
            tenantId = 1L,
            requesterMembershipId = 10L,
            requesterMembershipUuid = "mem-10",
            toolName = "wire_transfer",
            actionArgsHash = service.canonicalSha256(mapOf("amount" to 500, "to" to "acct-9")),
            status = "PENDING",
            expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
        )
        `when`(repo.findByUuid(1L, "appr-1")).thenReturn(pending)

        assertThrows(ProblemException::class.java) {
            service.approve(1L, 10L, "mem-10", "appr-1", "self")
        }

        val approvedAt = OffsetDateTime.now(ZoneOffset.UTC).plusSeconds(120)
        val approvedRecord = pending.copy(status = "APPROVED", mandateExpiresAt = approvedAt)
        `when`(
            repo.approve(
                kEq(1L),
                kEq(100L),
                kEq(20L),
                kEq("mem-20"),
                Mockito.any(),
                kAnyString(),
                kAnyLocalDateTime(),
                kAnyLocalDateTime()
            )
        ).thenReturn(true)
        `when`(repo.findByUuid(1L, "appr-1")).thenReturn(pending, approvedRecord)

        val approveResp = service.approve(1L, 20L, "mem-20", "appr-1", "ok")
        assertTrue(approveResp.mandateToken.startsWith("mnd_"))

        `when`(repo.findByMandateHash(kEq(1L), kAnyString())).thenReturn(approvedRecord)
        // 参数被篡改 -> ARGS_MISMATCH
        val tampered = service.verifyAndConsumeMandate(
            1L, approveResp.mandateToken, "wire_transfer", mapOf("amount" to 9999, "to" to "acct-9")
        )
        assertEquals(MandateVerifyResult.ARGS_MISMATCH, tampered)

        // 参数一致 -> 原子消费成功
        `when`(
            repo.consumeMandateAtomically(
                kEq(1L),
                kAnyString(),
                kEq("wire_transfer"),
                kEq(pending.actionArgsHash),
                kAnyLocalDateTime()
            )
        ).thenReturn(true, false)

        val ok = service.verifyAndConsumeMandate(
            1L, approveResp.mandateToken, "wire_transfer", mapOf("to" to "acct-9", "amount" to 500)
        )
        assertEquals(MandateVerifyResult.VALID_CONSUMED, ok)

        // 二次重放 -> INVALID_OR_EXPIRED
        val replay = service.verifyAndConsumeMandate(
            1L, approveResp.mandateToken, "wire_transfer", mapOf("to" to "acct-9", "amount" to 500)
        )
        assertEquals(MandateVerifyResult.INVALID_OR_EXPIRED, replay)
    }

    // ------------------------------------------------------------------
    // Task 9：DEPARTMENT_LEADER 路由审批单的批准者强校验（不依赖 enforceApproverMatch）
    // ------------------------------------------------------------------

    private fun leaderRoutedPending(uuid: String): AgentActionApprovalRecord = AgentActionApprovalRecord(
        id = 200L,
        uuid = uuid,
        tenantId = 1L,
        agentId = 10L,
        agentUuid = "ag-1",
        requesterMembershipId = 500L,
        requesterMembershipUuid = "ag-1",
        onBehalfOfMembershipId = 10L,
        onBehalfOfMembershipUuid = "mem-10",
        expectedApproverMembershipId = 777L,
        toolName = "wire_transfer",
        actionArgsHash = service.canonicalSha256(mapOf("amount" to 1)),
        status = "PENDING",
        approverRouting = "DEPARTMENT_LEADER",
        expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
    )

    private fun stubLeaderApproval(approverMembershipId: Long, approverUuid: String, uuid: String) {
        val pending = leaderRoutedPending(uuid)
        val approved = pending.copy(status = "APPROVED", approverMembershipId = approverMembershipId)
        `when`(repo.findByUuid(1L, uuid)).thenReturn(pending, approved)
        `when`(
            repo.approve(
                kEq(1L),
                kEq(200L),
                kEq(approverMembershipId),
                kEq(approverUuid),
                Mockito.any(),
                kAnyString(),
                kAnyLocalDateTime(),
                kAnyLocalDateTime()
            )
        ).thenReturn(true)
    }

    @Test
    fun `department-leader routed approval cannot be approved by the on-behalf-of member`() {
        stubLeaderApproval(10L, "mem-10", "appr-dl-self")

        val ex = assertThrows(ProblemException::class.java) {
            service.approve(
                tenantId = 1L,
                approverMembershipId = 10L,
                approverMembershipUuid = "mem-10",
                approvalUuid = "appr-dl-self",
                decisionNote = "self",
                enforceApproverMatch = false
            )
        }
        assertEquals("agent_approval_self_forbidden", ex.code)
    }

    @Test
    fun `department-leader routed approval rejects an approver who is not the designated leader`() {
        stubLeaderApproval(888L, "mem-888", "appr-dl-other")

        val ex = assertThrows(ProblemException::class.java) {
            service.approve(
                tenantId = 1L,
                approverMembershipId = 888L,
                approverMembershipUuid = "mem-888",
                approvalUuid = "appr-dl-other",
                decisionNote = "not the leader",
                enforceApproverMatch = false
            )
        }
        assertEquals("access_denied", ex.code)

        // 指定 leader 本人可以正常批准（强校验不得误伤）
        stubLeaderApproval(777L, "mem-777", "appr-dl-leader")
        val resp = service.approve(1L, 777L, "mem-777", "appr-dl-leader", "ok", enforceApproverMatch = false)
        assertTrue(resp.mandateToken.startsWith("mnd_"))
    }

    @Test
    fun `rows without routing keep their previous behavior`() {
        val pending = AgentActionApprovalRecord(
            id = 300L,
            uuid = "appr-no-routing",
            tenantId = 1L,
            requesterMembershipId = 500L,
            requesterMembershipUuid = "ag-1",
            onBehalfOfMembershipId = 10L,
            onBehalfOfMembershipUuid = "mem-10",
            expectedApproverMembershipId = null,
            toolName = "wire_transfer",
            actionArgsHash = service.canonicalSha256(mapOf("amount" to 2)),
            status = "PENDING",
            approverRouting = null,
            expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
        )
        // approverRouting 为空的行维持旧行为：受托成员本人（非 requester）也可批准
        `when`(repo.findByUuid(1L, "appr-no-routing")).thenReturn(
            pending,
            pending.copy(status = "APPROVED", approverMembershipId = 10L),
            pending,
            pending.copy(status = "APPROVED", approverMembershipId = 888L)
        )
        `when`(
            repo.approve(
                kEq(1L),
                kEq(300L),
                Mockito.anyLong(),
                Mockito.anyString(),
                Mockito.any(),
                kAnyString(),
                kAnyLocalDateTime(),
                kAnyLocalDateTime()
            )
        ).thenReturn(true)

        val byDelegated = service.approve(1L, 10L, "mem-10", "appr-no-routing", "ok", enforceApproverMatch = false)
        assertTrue(byDelegated.mandateToken.startsWith("mnd_"))

        val byThirdParty = service.approve(1L, 888L, "mem-888", "appr-no-routing", "ok", enforceApproverMatch = false)
        assertTrue(byThirdParty.mandateToken.startsWith("mnd_"))
    }

    // ------------------------------------------------------------------
    // Fix round 1：pending 行复用键必须包含 on_behalf_of_membership_id——
    // 委托请求不得复用非委托行，也不得复用为其他主体创建的行；
    // 否则存储 routing 与实际请求错位，approve 的 leader 强校验被绕开。
    // ------------------------------------------------------------------

    private fun pendingRow(
        uuid: String,
        onBehalfOfMembershipId: Long?,
        approverRouting: String?,
        expectedApproverMembershipId: Long?,
        actionArgsHash: String
    ): AgentActionApprovalRecord = AgentActionApprovalRecord(
        id = 400L,
        uuid = uuid,
        tenantId = 1L,
        agentId = null,
        agentUuid = "ag-1",
        requesterMembershipId = 500L,
        requesterMembershipUuid = "ag-1",
        onBehalfOfMembershipId = onBehalfOfMembershipId,
        onBehalfOfMembershipUuid = onBehalfOfMembershipId?.let { "mem-$it" },
        expectedApproverMembershipId = expectedApproverMembershipId,
        toolName = "wire_transfer",
        actionArgsHash = actionArgsHash,
        status = "PENDING",
        approverRouting = approverRouting,
        expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
    )

    private fun stubPendingLookup(
        hash: String,
        rowsByOnBehalfOf: Map<Long?, AgentActionApprovalRecord>
    ) {
        rowsByOnBehalfOf.forEach { (onBehalfOf, row) ->
            `when`(
                repo.findActivePending(
                    kEq(1L),
                    kEq(500L),
                    kEq<Long?>(null),
                    kEq("wire_transfer"),
                    kEq(hash),
                    kAnyLocalDateTime(),
                    kEq(onBehalfOf)
                )
            ).thenReturn(row)
        }
    }

    private fun callPending(onBehalfOfMembershipId: Long?, approverRouting: String?): AgentActionApprovalRecord =
        service.createOrReusePending(
            tenantId = 1L,
            agentId = null,
            agentUuid = "ag-1",
            requesterMembershipId = 500L,
            requesterMembershipUuid = "ag-1",
            onBehalfOfMembershipId = onBehalfOfMembershipId,
            onBehalfOfMembershipUuid = onBehalfOfMembershipId?.let { "mem-$it" },
            expectedApproverMembershipId = null,
            toolName = "wire_transfer",
            providerCode = null,
            actionArgs = mapOf("amount" to 1),
            reason = "r",
            approverRouting = approverRouting
        )

    @Test
    fun `delegated request does not reuse a non-delegated pending row for the same agent tool and args`() {
        val hash = service.canonicalSha256(mapOf("amount" to 1))
        val ownerRouted = pendingRow(
            uuid = "appr-owner-row",
            onBehalfOfMembershipId = null,
            approverRouting = "OWNER_OR_POLICY_ROLE",
            expectedApproverMembershipId = 501L,
            actionArgsHash = hash
        )
        val leaderRouted = pendingRow(
            uuid = "appr-leader-row",
            onBehalfOfMembershipId = 10L,
            approverRouting = "DEPARTMENT_LEADER",
            expectedApproverMembershipId = 777L,
            actionArgsHash = hash
        )
        stubPendingLookup(hash, mapOf(null to ownerRouted, 10L to leaderRouted))

        // 非委托请求命中 owner 路由行
        val forAgent = callPending(onBehalfOfMembershipId = null, approverRouting = "OWNER_OR_POLICY_ROLE")
        assertEquals("appr-owner-row", forAgent.uuid)

        // 同 agent/tool/argsHash 的委托请求绝不复用非委托行：查到的是
        // onBehalfOf=10 的 DEPARTMENT_LEADER 行（expectedApprover 为 leader）
        val forDelegate = callPending(onBehalfOfMembershipId = 10L, approverRouting = "DEPARTMENT_LEADER")
        assertEquals("appr-leader-row", forDelegate.uuid)
        assertEquals("DEPARTMENT_LEADER", forDelegate.approverRouting)
        assertEquals(777L, forDelegate.expectedApproverMembershipId)
        assertEquals(10L, forDelegate.onBehalfOfMembershipId)
    }

    @Test
    fun `request for another subject does not reuse the first subject's pending row`() {
        val hash = service.canonicalSha256(mapOf("amount" to 1))
        val subjectA = pendingRow(
            uuid = "appr-subj-a",
            onBehalfOfMembershipId = 10L,
            approverRouting = "DEPARTMENT_LEADER",
            expectedApproverMembershipId = 777L,
            actionArgsHash = hash
        )
        val subjectB = pendingRow(
            uuid = "appr-subj-b",
            onBehalfOfMembershipId = 20L,
            approverRouting = "ON_BEHALF_OF_USER",
            expectedApproverMembershipId = null,
            actionArgsHash = hash
        )
        stubPendingLookup(hash, mapOf(10L to subjectA, 20L to subjectB))

        val forA = callPending(onBehalfOfMembershipId = 10L, approverRouting = "DEPARTMENT_LEADER")
        assertEquals("appr-subj-a", forA.uuid)
        assertEquals(10L, forA.onBehalfOfMembershipId)

        val forB = callPending(onBehalfOfMembershipId = 20L, approverRouting = "ON_BEHALF_OF_USER")
        assertEquals("appr-subj-b", forB.uuid)
        assertEquals(20L, forB.onBehalfOfMembershipId)
    }
}
