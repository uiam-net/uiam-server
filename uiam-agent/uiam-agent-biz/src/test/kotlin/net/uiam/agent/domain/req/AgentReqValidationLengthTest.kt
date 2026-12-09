package net.uiam.agent.domain.req

import jakarta.validation.Validation
import jakarta.validation.Validator
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.agent.domain.req.template.AgentTemplateCreateReq
import kotlin.test.assertEquals

/**
 * Agent 域 Req 校验长度边界测试：@Size 上限必须与 DB 列宽对齐——超限请求应在
 * bean validation 层被 400 拒绝，而不是落库时触发 SQL 截断/报错变成用户可触发的 500。
 *
 * 列宽权威（Liquibase changelog）：
 * - `identity_agent_identities.agent_code` varchar(64)、`external_agent_system` varchar(32)
 *   （migrations/13-agent/004-agent-identities-extend.yaml）
 * - `agent_templates.name` varchar(100)（migrations/13-agent/003-agent-templates-create.yaml）
 *
 * 逐字段钉死「上限值通过 / 上限+1 被拒」。
 *
 * 实现注记：agent-api 对 jakarta.validation-api 仅 compileOnly（模块内无校验实现），
 * agent-biz 经 unilibs-web starter 传递 hibernate-validator，故本测试放在 agent-biz，
 * 用默认 [Validation.buildDefaultValidatorFactory] 真跑校验而非反射断言注解值。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("Agent Req @Size 上限与 DB 列宽对齐（上限通过 / 上限+1 拒绝）")
class AgentReqValidationLengthTest {

    private val validator: Validator = Validation.buildDefaultValidatorFactory().validator

    /** 返回校验失败的属性名集合（空集 = 通过） */
    private fun invalidProperties(bean: Any): Set<String> =
        validator.validate(bean).mapTo(mutableSetOf()) { it.propertyPath.toString() }

    private fun instantiateReq(
        agentCode: String? = null,
        externalAgentSystem: String? = null,
    ) = AgentInstantiateReq(
        templateUuid = "0198a7c0-0000-7000-8000-000000000001",
        agentCode = agentCode,
        ownerTeamUuid = "0198a7c0-0000-7000-8000-000000000002",
        ownerUserUuid = "0198a7c0-0000-7000-8000-000000000003",
        externalAgentSystem = externalAgentSystem
    )

    @Test
    fun `实例化 agentCode 恰 64 字符通过（agent_code varchar(64)）`() {
        assertEquals(emptySet<String>(), invalidProperties(instantiateReq(agentCode = "a".repeat(64))))
    }

    @Test
    fun `实例化 agentCode 65 字符被拒`() {
        assertEquals(setOf("agentCode"), invalidProperties(instantiateReq(agentCode = "a".repeat(65))))
    }

    @Test
    fun `更新 agentCode 恰 64 字符通过`() {
        assertEquals(emptySet<String>(), invalidProperties(AgentUpdateReq(agentCode = "a".repeat(64))))
    }

    @Test
    fun `更新 agentCode 65 字符被拒`() {
        assertEquals(setOf("agentCode"), invalidProperties(AgentUpdateReq(agentCode = "a".repeat(65))))
    }

    @Test
    fun `externalAgentSystem 恰 32 字符通过（external_agent_system varchar(32)）`() {
        assertEquals(
            emptySet<String>(),
            invalidProperties(instantiateReq(externalAgentSystem = "s".repeat(32)))
        )
    }

    @Test
    fun `externalAgentSystem 33 字符被拒`() {
        assertEquals(
            setOf("externalAgentSystem"),
            invalidProperties(instantiateReq(externalAgentSystem = "s".repeat(33)))
        )
    }

    private fun templateCreateReq(name: String) = AgentTemplateCreateReq(
        code = "external-consumer",
        name = name,
        version = "1.0.0"
    )

    @Test
    fun `模板名恰 100 字符通过（agent_templates name 列 varchar(100)）`() {
        assertEquals(emptySet<String>(), invalidProperties(templateCreateReq("n".repeat(100))))
    }

    @Test
    fun `模板名 101 字符被拒`() {
        assertEquals(setOf("name"), invalidProperties(templateCreateReq("n".repeat(101))))
    }
}
