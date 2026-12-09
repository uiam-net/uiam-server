package net.uiam.server.smoke

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.api.Tag
import net.uiam.agent.service.impl.AgentToolCallDigestParser
import net.uiam.agent.service.impl.AgentToolCallDigestPromptBuilder
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.impl.AuditNaturalQueryParser
import net.uiam.audit.service.impl.AuditNaturalQueryPromptBuilder
import net.uiam.audit.service.impl.IdentityNaturalQueryParser
import net.uiam.audit.service.impl.IdentityNaturalQueryPromptBuilder
import net.uiam.audit.service.impl.SecurityDigestParser
import net.uiam.audit.service.impl.SecurityDigestPromptBuilder
import net.uiam.audit.service.impl.UserActivityDigestParser
import net.uiam.audit.service.impl.UserActivityDigestPromptBuilder
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.service.impl.PermissionRecommendationParser
import net.uiam.authz.service.impl.PermissionRecommendationPromptBuilder
import net.uiam.authz.service.impl.RoleChangeImpactParser
import net.uiam.authz.service.impl.RoleChangeImpactPromptBuilder
import net.uiam.authz.service.impl.RoleSlimmingParser
import net.uiam.authz.service.impl.RoleSlimmingPromptBuilder
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.ai.OpenAiCompatibleLlmClient
import net.uiam.core.service.impl.OffboardingChecklistParser
import net.uiam.core.service.impl.OffboardingChecklistPromptBuilder
import tools.jackson.databind.json.JsonMapper

/**
 * 真实 LLM 冒烟（llm-smoke S1）。
 *
 * 验证各能力「提示词 → 真实模型 → parser 白名单」全链路：真实模型输出不满足
 * parser 结构白名单（非 JSON、缺字段、条数超限）时此处即红——这是 mock 单测
 * 覆盖不到的唯一盲区。断言只做结构级校验，不评判内容质量。
 *
 * 默认 skip（无 key），CI 不受影响。真实出网运行：
 * ```bash
 * UIAM_AI_LLM_API_KEY=sk-xxx ./gradlew :uiam-server:test --tests "*AiLlmSmoke*"
 * ```
 * base-url / model 可用 UIAM_AI_LLM_BASE_URL / UIAM_AI_LLM_MODEL 覆盖（与
 * application.yml 占位符同名）；注意 Gradle 会对环境变化换新 daemon，无需手工清理。
 * 不连库不起 Spring：facts 全部手工构造最小确定性数据。
 */
@Tag("llm-smoke")
@EnabledIfEnvironmentVariable(named = "UIAM_AI_LLM_API_KEY", matches = ".+")
class AiLlmSmokeTest {

    private val props = LlmProperties(
        enabled = true,
        baseUrl = System.getenv("UIAM_AI_LLM_BASE_URL") ?: "https://api.deepseek.com",
        apiKey = System.getenv("UIAM_AI_LLM_API_KEY") ?: "",
        model = System.getenv("UIAM_AI_LLM_MODEL") ?: "deepseek-chat",
        timeoutMs = 60_000
    )

    private val client: LlmChatClient = OpenAiCompatibleLlmClient(props)

    private fun complete(system: String, user: String, jsonMode: Boolean = true): String =
        client.complete(LlmChatRequest(system = system, user = user, jsonMode = jsonMode)).content

    @Test
    fun `connectivity - plain completion returns non-blank content`() {
        val content = complete(
            system = "你是连通性探针。只回复两个汉字：正常",
            user = "ping",
            jsonMode = false
        )

        assertTrue(content.isNotBlank(), "模型返回空内容")
    }

    @Test
    fun `P5 security digest - narrative satisfies parser whitelist`() {
        val facts = SecurityDigestPromptBuilder.DigestFacts(
            windowDays = 7,
            alertsTotal = 3,
            alertsOpen = 2,
            alertsBySeverity = linkedMapOf("high" to 2, "medium" to 1, "low" to 0, "critical" to 0),
            failedLogins = 42,
            recentAlerts = listOf(
                SecurityDigestPromptBuilder.RecentAlertFact(
                    alertType = "brute_force",
                    severity = "high",
                    username = "alice",
                    clientIp = "1.2.3.4",
                    occurredAt = "2026-09-10T10:00:00+08:00",
                    status = "open"
                )
            )
        )

        val narrative = SecurityDigestParser.parse(
            complete(SecurityDigestPromptBuilder.SYSTEM_PROMPT, SecurityDigestPromptBuilder.buildUserPrompt(facts))
        )

        assertTrue(narrative.digest.isNotBlank())
        assertTrue(narrative.focusItems.size <= 5)
    }

    @Test
    fun `P8 audit nl query - interpreted params within whitelist bounds`() {
        val question = "最近一天有哪些登录失败的记录？"
        val spec = AuditNaturalQueryParser.parse(
            complete(
                AuditNaturalQueryPromptBuilder.SYSTEM_PROMPT,
                AuditNaturalQueryPromptBuilder.buildUserPrompt(question, "2026-09-10T10:00:00")
            )
        )

        assertTrue(spec.hoursBack in 1..720)
        assertTrue(spec.limit in 1..50)
        if (spec.auditType != null) assertTrue(spec.auditType in AuditTypeEnum.entries)
        if (spec.action != null) assertTrue(spec.action in AuditActionEnum.entries)
    }

    @Test
    fun `P7 role change impact - impact summary non-blank`() {
        val facts = RoleChangeImpactPromptBuilder.ChangeFacts(
            roleCode = "ops",
            roleName = "运维角色",
            holderCount = 5,
            added = listOf(RoleChangeImpactPromptBuilder.PermissionFact("system:user:delete", "删除用户")),
            removed = listOf(RoleChangeImpactPromptBuilder.PermissionFact("system:role:assign", "分配角色"))
        )

        val narrative = RoleChangeImpactParser.parse(
            complete(RoleChangeImpactPromptBuilder.SYSTEM_PROMPT, RoleChangeImpactPromptBuilder.buildUserPrompt(facts))
        )

        assertTrue(narrative.impactSummary.isNotBlank())
        assertTrue(narrative.riskItems.size <= 5)
    }

    @Test
    fun `P9 permission recommendation - picks respect catalog whitelist`() {
        val catalog = listOf(
            PermissionEntity(uuid = "p1", code = "system:user:list", name = "查询用户"),
            PermissionEntity(uuid = "p2", code = "system:user:create", name = "创建用户"),
            PermissionEntity(uuid = "p3", code = "system:role:assign", name = "分配角色")
        )
        val validCodes = catalog.mapNotNull { it.code }.toSet()

        val parsed = PermissionRecommendationParser.parse(
            complete(
                PermissionRecommendationPromptBuilder.SYSTEM_PROMPT,
                PermissionRecommendationPromptBuilder.buildUserPrompt("需要管理用户并给他们分配角色", catalog)
            ),
            validCodes
        )

        assertTrue(parsed.summary.isNotBlank())
        assertTrue(parsed.recommendations.size <= PermissionRecommendationParser.MAX_ITEMS)
        parsed.recommendations.forEach { pick ->
            assertTrue(pick.code in validCodes, "推荐了目录外权限: ${pick.code}")
            assertTrue(pick.reason.isNotBlank())
        }
    }

    @Test
    fun `P10 agent tool call digest - digest non-blank with bounded risk items`() {
        val facts = AgentToolCallDigestPromptBuilder.DigestFacts(
            agentName = "报表机器人",
            clientId = "client-001",
            windowDays = 7,
            totalCalls = 120,
            successCount = 110,
            failureCount = 10,
            topTools = listOf("query_report" to 80, "export_data" to 25),
            recentCalls = listOf(
                AgentToolCallDigestPromptBuilder.DigestFacts.RecentCall(
                    tool = "export_data",
                    result = "FAILURE",
                    errorMessage = "权限不足",
                    occurredAt = "2026-09-10T10:00:00+08:00"
                )
            )
        )

        val narrative = AgentToolCallDigestParser.parse(
            complete(AgentToolCallDigestPromptBuilder.SYSTEM_PROMPT, AgentToolCallDigestPromptBuilder.buildUserPrompt(facts))
        )

        assertTrue(narrative.digest.isNotBlank())
        assertTrue(narrative.riskItems.size <= 5)
    }

    @Test
    fun `P13 offboarding checklist - handover summary non-blank`() {
        val facts = OffboardingChecklistPromptBuilder.ChecklistFacts(
            displayName = "张三",
            roles = listOf("ops" to "运维角色"),
            apiKeys = listOf(Triple("报表key", "rpt_", 1)),
            ledDepartments = listOf("数据部" to "/总公司/数据部"),
            identityBindings = listOf("github" to "zhang***"),
            bindingsAvailable = true
        )

        val narrative = OffboardingChecklistParser.parse(
            complete(OffboardingChecklistPromptBuilder.SYSTEM_PROMPT, OffboardingChecklistPromptBuilder.buildUserPrompt(facts))
        )

        assertTrue(narrative.summary.isNotBlank())
        assertTrue(narrative.riskItems.size <= 5)
    }

    @Test
    fun `P14 user activity digest - findings non-blank with bounded risk items`() {
        fun window(total: Long, failureRate: Double?) = UserActivityDigestPromptBuilder.WindowFacts(
            totalActions = total,
            successCount = (total - if (failureRate == null) 0 else (total * failureRate).toInt()).toInt(),
            failureCount = if (failureRate == null) 0 else (total * failureRate).toInt(),
            failureRate = failureRate,
            distinctModules = 2,
            distinctIps = 1,
            offHoursCount = 0,
            topActions = listOf("UPDATE" to 5),
            topModules = listOf("user" to 5)
        )
        val facts = UserActivityDigestPromptBuilder.DigestFacts(
            displayName = "张三",
            baselineDays = 30,
            currentDays = 7,
            baseline = window(40, 0.1),
            current = window(12, 0.25),
            baselineEmpty = false
        )

        val narrative = UserActivityDigestParser.parse(
            complete(UserActivityDigestPromptBuilder.SYSTEM_PROMPT, UserActivityDigestPromptBuilder.buildUserPrompt(facts))
        )

        assertTrue(narrative.findings.isNotBlank())
        assertTrue(narrative.riskItems.size <= 5)
    }

    @Test
    fun `P16 risk explanation - llm refine returns parseable json over template`() {
        // P16 无独立 PromptBuilder：system prompt 在 RiskExplanationService.refineWithLlm 内联，
        // 此处逐字镜像（若服务侧措辞调整，本用例的镜像随之更新——漂移是有意的提示）。
        val system = "你是企业 IAM 的安全分析助手。基于给定的确定性规则引擎输出，用中文生成风险解释。" +
            "客观描述系统记录，不做指控性推断，不编造记录之外的事实。" +
            "输出 JSON：{\"summary\": \"3-4 句解释\", \"recommendations\": [\"建议1\", \"建议2\"]}"
        val facts = buildString {
            appendLine("成员：张三（画像 uuid-rp-001）")
            appendLine("风险分：72（HIGH）")
            appendLine("信号与标签：")
            appendLine("- TOXIC_PERMISSIONS 危险权限组合：同时持有 审批发起 与 审批通过")
            appendLine("- OFF_HOURS_ACCESS 非工作时间访问：近 7 天 3 次凌晨登录")
            appendLine("离职窗口内：false")
        }

        val raw = complete(system, facts)

        // 生产路径对解析失败回退模板（best-effort refine）；smoke 更严：真实模型必须给出
        // 合法 JSON 且 summary 非空——回退即视为全链路失败（这是 mock 单测够不到的盲区）。
        val root = JsonMapper.builder().build().readTree(raw)
        assertTrue(root.get("summary")?.asText()?.isNotBlank() == true, "LLM 风险解释缺非空 summary: $raw")
        val recommendations = root.get("recommendations")
        assertTrue(recommendations != null && recommendations.isArray, "LLM 风险解释缺 recommendations 数组: $raw")
    }

    @Test
    fun `P17 identity nl query - intent within whitelist and keyword sanitized`() {
        val question = "哪些人拥有财务相关的角色？"
        val spec = IdentityNaturalQueryParser.parse(
            complete(
                IdentityNaturalQueryPromptBuilder.SYSTEM_PROMPT,
                IdentityNaturalQueryPromptBuilder.buildUserPrompt(question, "2026-09-13T10:00:00")
            )
        )

        // 清晰问句必须落进四个白名单意图之一（映射失败 → null → smoke 红）
        assertTrue(spec.intent != null, "意图未落白名单: $spec")
        assertTrue(spec.limit in IdentityNaturalQueryParser.MIN_LIMIT..IdentityNaturalQueryParser.MAX_LIMIT)
        spec.keyword?.let { keyword ->
            assertTrue(keyword.length <= IdentityNaturalQueryParser.MAX_KEYWORD_LENGTH)
            assertTrue(!keyword.contains('%') && !keyword.contains('_') && !keyword.contains('\\'), "关键词含注入噪声: $keyword")
        }
    }

    @Test
    fun `S6 role slimming - verdicts and references respect matrix whitelist`() {
        val digests = listOf(
            RoleSlimmingPromptBuilder.DigestRow(
                roleCode = "finance_admin", roleName = "财务管理员", holderCount = 4,
                permissionCode = "tenant:audit:view", permissionName = "查看审计", method = "GET",
                path = "/sysv1/audit-logs", usageStatus = "ACTIVE", totalUseCount = 120,
                memberCount = 3, activeMemberCount = 3, lastUsedDaysAgo = 0,
            ),
            RoleSlimmingPromptBuilder.DigestRow(
                roleCode = "finance_admin", roleName = "财务管理员", holderCount = 4,
                permissionCode = "tenant:role:create", permissionName = "创建角色", method = "POST",
                path = "/admv1/roles", usageStatus = "NEVER_USED", totalUseCount = 0,
                memberCount = 0, activeMemberCount = 0, lastUsedDaysAgo = null,
            ),
            RoleSlimmingPromptBuilder.DigestRow(
                roleCode = "finance_admin", roleName = "财务管理员", holderCount = 4,
                permissionCode = "tenant:permission:delete", permissionName = "删除权限", method = "DELETE",
                path = "/admv1/spaces/permissions/{id}", usageStatus = "DORMANT", totalUseCount = 6,
                memberCount = 2, activeMemberCount = 0, lastUsedDaysAgo = 45,
            ),
        )
        val rolePerms = mapOf("finance_admin" to digests.map { it.permissionCode }.toSet())

        val parsed = RoleSlimmingParser.parse(
            complete(
                RoleSlimmingPromptBuilder.SYSTEM_PROMPT,
                RoleSlimmingPromptBuilder.buildUserPrompt(digests)
            ),
            setOf("finance_admin"),
            rolePerms
        )

        assertTrue(parsed.summary.isNotBlank())
        parsed.recommendations.forEach { rec ->
            assertEquals("finance_admin", rec.roleCode, "引用了矩阵外角色: ${rec.roleCode}")
            assertTrue(rec.verdict in setOf("KEEP", "TRIM"))
            if (rec.verdict == "TRIM") {
                assertTrue(rec.unusedCodes.isNotEmpty(), "TRIM 缺 never_used 证据")
                assertTrue(rec.unusedCodes.contains("tenant:role:create"), "唯一 never_used 权限应被点名")
            }
            (rec.unusedCodes + rec.borderlineCodes).forEach { code ->
                assertTrue(code in rolePerms.getValue("finance_admin"), "引用了矩阵外权限: $code")
            }
        }
    }
}
