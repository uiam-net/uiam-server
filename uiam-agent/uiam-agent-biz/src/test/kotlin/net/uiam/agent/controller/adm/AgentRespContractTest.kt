package net.uiam.agent.controller.adm

import com.fasterxml.jackson.annotation.JsonIgnore
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.agent.domain.ref.AgentTemplateRef
import net.uiam.agent.domain.ref.AicRef
import net.uiam.agent.domain.ref.ExternalAgentRef
import net.uiam.agent.domain.ref.OwnerRef
import net.uiam.agent.domain.req.AgentTransferOwnerReq
import net.uiam.agent.domain.req.AgentUpdateReq
import net.uiam.agent.domain.resp.AgentCredentialResp
import net.uiam.agent.domain.resp.AgentInstantiateResp
import net.uiam.agent.domain.resp.AgentResp
import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.OrganizationRef
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tools.jackson.databind.JsonNode
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * /admv1/agents 对外契约结构守卫（acme UUID-only 契约的模块内兜底，
 * 全量扫描由 uiam-server 的 `UuidOnlyRespContractTest` 守卫族负责）。
 *
 * 断言四件事：
 * - Agent/凭据 Resp 的 uuid 双轨字段名：公开 `id` 为 uuid 字符串，内部雪花 id
 *   走 `internalXxxId` + `@JsonIgnore`（不出 JSON）；
 * - 嵌套 Ref 结构（brief 权威）：`aic: {aic,status}` / `template: {uuid,code,name,version}` /
 *   `owner: {team:{uuid,name}, user:{uuid,username}}` / `external_agent: {system,id}`，
 *   且旧扁平字段（template_id/owner_team_id/owner_user_id/aic_status/
 *   external_agent_system/external_agent_id）不得回流；
 * - JSON 字段名 snake_case（全局 SNAKE_CASE 命名策略下的实际线上形态）；
 * - 轮换响应一次性标记字段为 `secret_exposed_at`（台账裁定，不是 expires_at）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentResp 契约 - 嵌套 Ref 结构与 snake_case 输出")
class AgentRespContractTest {

    private val mapper = JacksonUtils.DEFAULT_MAPPER

    // ================================ AgentResp ================================

    @Test
    fun `AgentResp 输出嵌套 Ref 结构且内部 id 全部不出 JSON`() {
        val json = mapper.readTree(
            mapper.writeValueAsString(
                AgentResp(
                    id = "0198f0a1-7c1e-7115-9a2d-3f4a5b6c7d8e",
                    internalId = 99L,
                    agentCode = "sales-bot",
                    displayName = "销售机器人",
                    description = "负责销售线索跟进",
                    lifecycleStatus = "ACTIVE",
                    aic = AicRef(
                        aic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4",
                        status = "REGISTERED"
                    ),
                    template = AgentTemplateRef(
                        uuid = "tpl-uuid",
                        code = "data-export",
                        name = "数据导出服务",
                        version = "1.0.0"
                    ),
                    internalTemplateId = 55L,
                    applicationId = "app-uuid",
                    internalApplicationId = 777L,
                    owner = OwnerRef(
                        team = OrganizationRef(uuid = "team-uuid", name = "销售团队"),
                        user = IdentityRef(uuid = "user-uuid", username = "张三")
                    ),
                    internalOwnerTeamId = 5L,
                    internalOwnerUserId = 6L,
                    allowDelegation = false,
                    maxDelegationDepth = 3,
                    externalAgent = ExternalAgentRef(system = "lexcorp", id = "ext-1"),
                    source = "MANUAL",
                    lastReviewedAt = OffsetDateTime.parse("2026-09-01T10:15:30Z"),
                    createdAt = OffsetDateTime.parse("2026-09-06T10:15:30Z"),
                    tenantId = "tenant-uuid",
                    internalTenantId = 1L
                )
            )
        )

        // 公开自标识为 uuid 字符串
        assertEquals("0198f0a1-7c1e-7115-9a2d-3f4a5b6c7d8e", json.path("id").asText())
        // 标量公开字段（snake_case）
        listOf(
            "agent_code", "display_name", "description", "lifecycle_status",
            "allow_delegation", "max_delegation_depth",
            "last_reviewed_at", "created_at", "tenant_id"
        ).forEach { name -> assertTrue(json.has(name), "缺少公开字段 $name：\n$json") }

        // 嵌套 Ref：aic {aic, status}
        assertTrue(json.has("aic"), json.toString())
        assertEquals("1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4", json.path("aic").path("aic").asText())
        assertEquals("REGISTERED", json.path("aic").path("status").asText())

        // 嵌套 Ref：template {uuid, code, name, version}
        val template = json.path("template")
        assertEquals("tpl-uuid", template.path("uuid").asText())
        assertEquals("data-export", template.path("code").asText())
        assertEquals("数据导出服务", template.path("name").asText())
        assertEquals("1.0.0", template.path("version").asText())

        // 嵌套 Ref：owner {team: {uuid, name}, user: {uuid, username}}
        val owner = json.path("owner")
        assertEquals("team-uuid", owner.path("team").path("uuid").asText())
        assertEquals("销售团队", owner.path("team").path("name").asText())
        assertEquals("user-uuid", owner.path("user").path("uuid").asText())
        assertEquals("张三", owner.path("user").path("username").asText())

        // 嵌套 Ref：external_agent {system, id}
        assertEquals("lexcorp", json.path("external_agent").path("system").asText())
        assertEquals("ext-1", json.path("external_agent").path("id").asText())

        // 旧扁平字段不得回流（嵌套 Ref 化后被移除）
        listOf(
            "aic_status", "template_id", "owner_team_id", "owner_user_id",
            "external_agent_system", "external_agent_id"
        ).forEach { name -> assertFalse(json.has(name), "扁平字段 $name 已嵌套 Ref 化，不得回流：\n$json") }

        // 内部双轨字段全部不出 JSON
        listOf(
            "internal_id", "internal_template_id", "internal_application_id",
            "internal_owner_team_id", "internal_owner_user_id", "internal_tenant_id"
        ).forEach { name -> assertFalse(json.has(name), "内部字段 $name 不得出现在 JSON：\n$json") }

        assertEquals("tenant-uuid", json.path("tenant_id").asText())
    }

    @Test
    fun `AgentResp 无映射时 aic 与 external_agent 为 null 而非空壳对象`() {
        val json = mapper.readTree(
            mapper.writeValueAsString(AgentResp(id = "agent-uuid", agentCode = "sales-bot"))
        )

        // 全局 mapper 串行化 null 字段：无映射时嵌套 Ref 槽位为 null（不是 {} 空壳对象）
        assertTrue(json.path("aic").isNull, "无 AIC 时 aic 应为 null：$json")
        assertTrue(json.path("template").isNull, "无模板时 template 应为 null：$json")
        assertTrue(json.path("owner").isNull, "无归属时 owner 应为 null：$json")
        assertTrue(json.path("external_agent").isNull, "无外部映射时 external_agent 应为 null：$json")
        assertFalse(json.path("owner").isObject, "owner 不得为空壳对象：$json")
        assertFalse(json.path("external_agent").isObject, "external_agent 不得为空壳对象：$json")
    }

    @Test
    fun `AgentResp 内部双轨字段为 Long 且标注 JsonIgnore`() {
        val internalFields = AgentResp::class.java.declaredFields
            .filter { it.name.startsWith("internal") }

        assertEquals(
            setOf(
                "internalId", "internalTemplateId", "internalApplicationId",
                "internalOwnerTeamId", "internalOwnerUserId", "internalTenantId",
                "internalSpaceId"
            ),
            internalFields.map { it.name }.toSet(),
            "内部双轨字段集合必须完整（uuid 双轨的内部侧）"
        )
        internalFields.forEach { field ->
            assertEquals(
                Long::class.javaObjectType,
                field.type,
                "${field.name} 应为可空 Long（雪花内部 id）"
            )
            assertNotNull(
                field.getAnnotation(JsonIgnore::class.java),
                "${field.name} 必须标注 @JsonIgnore（UUID-only 双轨字段）"
            )
        }
        // 公开自标识为 uuid 字符串；关联对象为嵌套 Ref 类型
        assertEquals(String::class.java, AgentResp::class.java.getDeclaredField("id").type)
        assertEquals(AicRef::class.java, AgentResp::class.java.getDeclaredField("aic").type)
        assertEquals(AgentTemplateRef::class.java, AgentResp::class.java.getDeclaredField("template").type)
        assertEquals(OwnerRef::class.java, AgentResp::class.java.getDeclaredField("owner").type)
        assertEquals(ExternalAgentRef::class.java, AgentResp::class.java.getDeclaredField("externalAgent").type)
    }

    // ================================ 实例化 / 凭据 Resp ================================

    @Test
    fun `AgentInstantiateResp 字段名为 agent_client_id_client_secret`() {
        val json = mapper.readTree(
            mapper.writeValueAsString(
                AgentInstantiateResp(
                    agent = AgentResp(id = "agent-uuid", agentCode = "sales-bot"),
                    clientId = "agent-sales-bot",
                    clientSecret = "one-time-secret"
                )
            )
        )

        assertTrue(json.has("agent"), json.toString())
        assertEquals("agent-sales-bot", json.path("client_id").asText())
        assertEquals("one-time-secret", json.path("client_secret").asText())
        // agent 子对象同样 uuid-only
        assertEquals("agent-uuid", json.path("agent").path("id").asText())
        assertFalse(json.path("agent").has("internal_id"))
    }

    @Test
    fun `AgentCredentialResp 一次性标记为 secret_exposed_at 而非 expires_at`() {
        val json = mapper.readTree(
            mapper.writeValueAsString(
                AgentCredentialResp(
                    clientId = "agent-sales-bot",
                    clientSecret = "rotated-secret",
                    secretExposedAt = OffsetDateTime.parse("2026-09-06T10:15:30Z")
                )
            )
        )

        assertEquals("agent-sales-bot", json.path("client_id").asText())
        assertEquals("rotated-secret", json.path("client_secret").asText())
        assertTrue(json.has("secret_exposed_at"), "轮换响应应携带 secret_exposed_at：$json")
        assertFalse(json.has("expires_at"), "轮换响应不得出现 expires_at（台账裁定）：$json")
    }

    // ================================ Req snake_case ================================

    @Test
    fun `AgentUpdateReq 与 AgentTransferOwnerReq 输出 snake_case`() {
        val updateJson: JsonNode = mapper.readTree(
            mapper.writeValueAsString(
                AgentUpdateReq(displayName = "新名", agentCode = "new-code")
            )
        )
        assertTrue(updateJson.has("display_name"), updateJson.toString())
        assertTrue(updateJson.has("agent_code"), updateJson.toString())
        assertNull(updateJson.get("displayName"), "Req 不得输出驼峰字段")

        val transferJson: JsonNode = mapper.readTree(
            mapper.writeValueAsString(
                AgentTransferOwnerReq(ownerTeamUuid = "team-uuid", ownerUserUuid = "user-uuid")
            )
        )
        assertTrue(transferJson.has("owner_team_uuid"), transferJson.toString())
        assertTrue(transferJson.has("owner_user_uuid"), transferJson.toString())
    }
}
