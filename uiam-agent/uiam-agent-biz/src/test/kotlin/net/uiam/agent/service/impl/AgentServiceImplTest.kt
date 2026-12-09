package net.uiam.agent.service.impl

import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when` as whenever
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.context.ApplicationEventPublisher
import org.springframework.http.HttpStatus
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.req.AgentInstantiateReq
import net.uiam.agent.domain.req.AgentUpdateReq
import net.uiam.agent.domain.ref.AgentTemplateRef
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.OrganizationRef
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQuotaService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.jooq.Condition
import org.jooq.SortField
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [AgentServiceImpl] 单元测试（Agent 实例化四件套：M2M 应用 + SA membership + 模板角色 + 登记行）。
 *
 * 协作对象全部用原生 Mockito mock（applicationAdminService/roleService/两个仓储/quotaService/
 * 事件发布器），租户上下文用 [RequestContext] ThreadLocal 注入
 * （同 AgentIdentityServiceImplTest：不引 mockito-kotlin）。
 *
 * Matcher 裁定（同既有测试）：
 * - stubbing 用 anyString()/any() 注册 matcher，Kotlin 非空参数以 elvis 占位值兜底；
 * - verify + captor 时全部参数用 captor（all-or-none，不用 eq() 混搭——eq() 返回 null
 *   会触发 Kotlin 非空参数 NPE）；elvis 兜底值必须是**纯构造**对象，不得再调 any()
 *   （否则重复注册 matcher）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentService - Agent 实例化（模板 → M2M 应用 → 角色 → 登记行）")
class AgentServiceImplTest {

    private val templateRepository: AgentTemplateRepository = Mockito.mock(AgentTemplateRepository::class.java)
    private val identityRepository: AgentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
    private val applicationAdminService: IApplicationAdminService =
        Mockito.mock(IApplicationAdminService::class.java)
    private val roleService: IRoleService = Mockito.mock(IRoleService::class.java)
    private val quotaService: ITenantQuotaService = Mockito.mock(ITenantQuotaService::class.java)
    private val eventPublisher: ApplicationEventPublisher = Mockito.mock(ApplicationEventPublisher::class.java)
    private val tenantRepository: TenantRepository = Mockito.mock(TenantRepository::class.java)

    private val service = AgentServiceImpl(
        templateRepository,
        identityRepository,
        applicationAdminService,
        roleService,
        quotaService,
        eventPublisher,
        tenantRepository
    )

    /** ACPs-spec-AIC v02.01 规范示例（实体 AIC，同 AgentIdentityServiceImplTest） */
    private val entityAic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4"

    private val oneTimeSecret = "one-time-plaintext-secret"

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(1L, "tenant-one")
        RequestContext.setSpaceId(1L)
        RequestContext.setUserId(9L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ================================ 测试夹具 ================================

    private fun req(
        templateUuid: String = "tpl-uuid",
        agentCode: String? = "sales-bot",
        displayName: String? = "销售机器人",
        description: String? = "负责销售线索跟进",
        ownerTeamUuid: String = "team-uuid",
        ownerUserUuid: String = "user-uuid",
        aic: String? = entityAic,
        externalAgentSystem: String? = "lexcorp",
        externalAgentId: String? = "ext-1"
    ) = AgentInstantiateReq(
        templateUuid = templateUuid,
        agentCode = agentCode,
        displayName = displayName,
        description = description,
        ownerTeamUuid = ownerTeamUuid,
        ownerUserUuid = ownerUserUuid,
        aic = aic,
        externalAgentSystem = externalAgentSystem,
        externalAgentId = externalAgentId
    )

    private fun template(
        riskLevel: String? = AgentTemplateEntity.RISK_MEDIUM,
        roleIds: String? = "[11,22]",
        scopes: String? = "[\"openid\",\"profile\",\"agent:read\"]",
        status: Int? = 1
    ) = AgentTemplateEntity(
        id = 99L,
        uuid = "tpl-uuid",
        tenantId = 0L,
        code = "data-export",
        name = "数据导出服务",
        version = "1.0.0",
        roleIds = roleIds,
        scopes = scopes,
        allowDelegation = false,
        maxDelegationDepth = 3,
        riskLevel = riskLevel,
        status = status
    )

    private fun secretResp(
        internalId: Long? = 777L,
        clientId: String = "agent-sales-bot"
    ) = ApplicationSecretResp(
        id = "app-uuid",
        internalId = internalId,
        clientId = clientId,
        clientSecret = oneTimeSecret
    )

    /** 纯构造占位（不注册任何 matcher），仅用于 captor elvis 兜底满足 Kotlin 非空类型。 */
    private fun plainCreateReq(): ApplicationCreateReq = ApplicationCreateReq(
        code = "placeholder",
        name = "placeholder",
        description = null,
        appType = "SERVICE",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null
    )

    private fun plainIdentityEntity(): AgentIdentityEntity = AgentIdentityEntity()

    private fun plainLifecycleEvent(): AgentLifecycleEvent =
        AgentLifecycleEvent("agent.created", "", null, 1L, null, 0L, null, null)

    private fun anyString(): String = org.mockito.ArgumentMatchers.anyString() ?: ""

    /** stubbing/never-verify 用的 any() matcher（elvis 兜底满足 Kotlin 非空参数）。 */
    private fun anyCreateReq(): ApplicationCreateReq =
        org.mockito.ArgumentMatchers.any(ApplicationCreateReq::class.java) ?: plainCreateReq()

    private fun anyIdentityEntity(): AgentIdentityEntity =
        org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: AgentIdentityEntity()

    /** 成功路径基线桩：模板 + owner 解析 + 应用/SA membership。 */
    private fun stubHappyPath(
        tmpl: AgentTemplateEntity = template(),
        secret: ApplicationSecretResp = secretResp(),
        membershipId: Long? = 555L
    ) {
        whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(tmpl)
        whenever(identityRepository.ownerTeamIdByUuid("team-uuid")).thenReturn(5L)
        whenever(identityRepository.ownerUserIdByUuid("user-uuid")).thenReturn(6L)
        whenever(applicationAdminService.createApplication(anyString(), anyCreateReq())).thenReturn(secret)
        whenever(applicationAdminService.findServiceAccountMembershipId("777")).thenReturn(membershipId)
        whenever(identityRepository.nextId()).thenReturn(100L)
    }

    /** 全参数 captor 校验 createApplication（all-or-none），返回捕获的请求对象。 */
    private fun verifyCreateApplication(): ApplicationCreateReq {
        val tenantCaptor = ArgumentCaptor.forClass(String::class.java)
        val appCaptor = ArgumentCaptor.forClass(ApplicationCreateReq::class.java)
        verify(applicationAdminService).createApplication(
            tenantCaptor.capture() ?: "",
            appCaptor.capture() ?: plainCreateReq()
        )
        assertEquals("1", tenantCaptor.value)
        return appCaptor.value
    }

    // ================================ 成功路径 ================================

    @Nested
    @DisplayName("成功路径")
    inner class Success {

        @Test
        fun `实例化四件套完整落位并返回一次性 secret`() {
            stubHappyPath()

            val resp = service.instantiate(req())

            // Resp：secret 一次性返回（仅存在于响应对象）
            assertEquals("agent-sales-bot", resp.clientId)
            assertEquals(oneTimeSecret, resp.clientSecret)
            assertNotNull(resp.agent.id)
            assertEquals("sales-bot", resp.agent.agentCode)

            // ① createApplication 收到 M2M 载体参数
            val appCaptor = verifyCreateApplication()
            assertEquals("agent-sales-bot", appCaptor.code)
            assertEquals("SERVICE", appCaptor.appType)
            assertEquals(listOf("client_credentials"), appCaptor.grantTypes)
            assertEquals(listOf("openid", "profile", "agent:read"), appCaptor.scopes)
            assertEquals("client_secret_post", appCaptor.tokenEndpointAuthMethod)

            // ② 模板角色逐个指派到 MACHINE 主体（subject = SA membership id）
            verify(roleService).assignToMachine(555L, 11L, 9L, null)
            verify(roleService).assignToMachine(555L, 22L, 9L, null)

            // ③ 登记行（治理权威）
            val entityCaptor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(identityRepository).insert(entityCaptor.capture() ?: plainIdentityEntity())
            assertEquals(777L, entityCaptor.value.applicationId)
            assertEquals(99L, entityCaptor.value.templateId)
            assertEquals(5L, entityCaptor.value.ownerTeamId)
            assertEquals(6L, entityCaptor.value.ownerUserId)
            assertEquals("REGISTERED", entityCaptor.value.aicStatus)
            assertEquals(entityAic, entityCaptor.value.aic)
            assertEquals("MANUAL", entityCaptor.value.source)
            assertEquals("ACTIVE", entityCaptor.value.lifecycleStatus)
            assertEquals("sales-bot", entityCaptor.value.agentCode)
            assertEquals(false, entityCaptor.value.allowDelegation)
            assertEquals(3, entityCaptor.value.maxDelegationDepth)
            assertEquals("lexcorp", entityCaptor.value.externalAgentSystem)
            assertEquals("ext-1", entityCaptor.value.externalAgentId)
            assertEquals(9L, entityCaptor.value.createdBy)

            // ④ 生命周期事件（Task 9 的监听器消费；本任务只保证发布）
            val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
            verify(eventPublisher).publishEvent(eventCaptor.capture() ?: plainLifecycleEvent())
            val event = eventCaptor.value
            assertEquals("agent.created", event.eventType)
            assertEquals(resp.agent.id, event.agentId)
            assertEquals("sales-bot", event.agentCode)
            assertEquals(1L, event.tenantId)
            assertEquals("tenant-one", event.tenantCode)
            assertEquals(1L, event.spaceId)
            assertEquals("team-uuid", event.ownerTeamUuid)
            assertEquals("user-uuid", event.ownerUserUuid)
        }

        @Test
        fun `secret 绝不进入事件对象`() {
            stubHappyPath()

            val resp = service.instantiate(req())

            assertEquals(oneTimeSecret, resp.clientSecret)
            val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
            verify(eventPublisher).publishEvent(eventCaptor.capture() ?: plainLifecycleEvent())
            assertTrue(!eventCaptor.value.toString().contains(oneTimeSecret))
        }

        @Test
        fun `无 aic 时登记行为 PENDING 且 agentCode 由 clientId 尾8位派生`() {
            stubHappyPath()

            val resp = service.instantiate(req(agentCode = null, aic = null))

            val entityCaptor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(identityRepository).insert(entityCaptor.capture() ?: plainIdentityEntity())
            assertEquals("PENDING", entityCaptor.value.aicStatus)
            assertNull(entityCaptor.value.aic)
            assertEquals(
                "agent-${resp.clientId.takeLast(8)}",
                entityCaptor.value.agentCode
            )
        }

        @Test
        fun `HIGH 风险模板用 private_key_jwt 客户端认证`() {
            stubHappyPath(tmpl = template(riskLevel = AgentTemplateEntity.RISK_HIGH))

            service.instantiate(req())

            assertEquals("private_key_jwt", verifyCreateApplication().tokenEndpointAuthMethod)
        }

        @Test
        fun `CRITICAL 风险模板用 private_key_jwt 客户端认证`() {
            stubHappyPath(tmpl = template(riskLevel = AgentTemplateEntity.RISK_CRITICAL))

            service.instantiate(req())

            assertEquals("private_key_jwt", verifyCreateApplication().tokenEndpointAuthMethod)
        }

        @Test
        fun `模板 scopes 为空时缺省 openid 与 profile`() {
            stubHappyPath(tmpl = template(scopes = null))

            service.instantiate(req())

            assertEquals(listOf("openid", "profile"), verifyCreateApplication().scopes)
        }

        @Test
        fun `AIC 输入规范化为大写存储`() {
            stubHappyPath()

            service.instantiate(req(aic = entityAic.lowercase()))

            val entityCaptor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(identityRepository).insert(entityCaptor.capture() ?: plainIdentityEntity())
            assertEquals(entityAic, entityCaptor.value.aic)
        }

        @Test
        fun `外部系统未指定时冲突检查按缺省系统 external 进行`() {
            stubHappyPath()

            service.instantiate(req(externalAgentSystem = null))

            verify(identityRepository).findByExternalMapping(1L, "external", "ext-1")
        }
    }

    // ================================ 失败路径 ================================

    @Nested
    @DisplayName("失败路径")
    inner class Failure {

        @Test
        fun `模板不存在返回 40419 且不创建应用`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND.problemCode, ex.code)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
        }

        @Test
        fun `模板已停用返回 40419`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template(status = 0))

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND.problemCode, ex.code)
            assertTrue(ex.message!!.contains("停用"))
        }

        @Test
        fun `配额已满返回 40310 且不创建应用`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template())
            whenever(quotaService.checkQuotaOrThrow(1L, TenantQuotaTypeEnum.AGENT)).thenThrow(
                ProblemException(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, "租户数字员工配额已满")
            )

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, ex.code)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
        }

        @Test
        fun `owner 团队缺失返回 40016 且不创建应用`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template())
            whenever(identityRepository.ownerTeamIdByUuid("team-uuid")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_OWNER_REQUIRED.problemCode, ex.code)
            assertTrue(ex.message!!.contains("团队"))
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
        }

        @Test
        fun `owner 用户缺失返回 40016`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template())
            whenever(identityRepository.ownerTeamIdByUuid("team-uuid")).thenReturn(5L)
            whenever(identityRepository.ownerUserIdByUuid("user-uuid")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_OWNER_REQUIRED.problemCode, ex.code)
            assertTrue(ex.message!!.contains("用户"))
        }

        @Test
        fun `AIC 结构非法返回 40020 且不创建应用`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template())
            whenever(identityRepository.ownerTeamIdByUuid("team-uuid")).thenReturn(5L)
            whenever(identityRepository.ownerUserIdByUuid("user-uuid")).thenReturn(6L)

            val ex = assertThrows<ProblemException> { service.instantiate(req(aic = "garbage")) }

            assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
        }

        @Test
        fun `外部映射已绑定不同编码返回 40913 且不落登记行`() {
            whenever(identityRepository.findByExternalMapping(1L, "lexcorp", "ext-1")).thenReturn(
                AgentIdentityEntity(
                    id = 1L,
                    uuid = "other-agent-uuid",
                    tenantId = 1L,
                    agentCode = "different-bot",
                    lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
                )
            )

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_EXTERNAL_MAPPING_CONFLICT.problemCode, ex.code)
            assertTrue(ex.message!!.contains("外部映射"))
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
            verify(identityRepository, never()).insert(anyIdentityEntity())
        }

        @Test
        fun `外部映射已绑定至已退役 Agent 返回 40913`() {
            whenever(identityRepository.findByExternalMapping(1L, "lexcorp", "ext-1")).thenReturn(
                AgentIdentityEntity(
                    id = 1L,
                    uuid = "retired-agent-uuid",
                    tenantId = 1L,
                    agentCode = "sales-bot",
                    lifecycleStatus = AgentIdentityEntity.LIFECYCLE_RETIRED
                )
            )

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.AGENT_EXTERNAL_MAPPING_CONFLICT.problemCode, ex.code)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
        }

        @Test
        fun `2A 同外部映射重试幂等返回既有实例且不重发 client_secret 不扣配额`() {
            val existing = AgentIdentityEntity(
                id = 88L,
                uuid = "existing-agent-uuid",
                tenantId = 1L,
                applicationId = 777L,
                agentCode = "sales-bot",
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
            )
            whenever(identityRepository.findByExternalMapping(1L, "lexcorp", "ext-1")).thenReturn(existing)
            whenever(identityRepository.applicationClientIdById(777L)).thenReturn("agent-sales-bot")

            val resp = service.instantiate(req())

            assertEquals("existing-agent-uuid", resp.agent.id)
            assertEquals("agent-sales-bot", resp.clientId)
            assertEquals(null, resp.clientSecret)
            verify(quotaService, never()).checkQuotaOrThrow(1L, TenantQuotaTypeEnum.AGENT)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
            verify(identityRepository, never()).insert(anyIdentityEntity())
        }

        @Test
        fun `2A 支持 templateCode 回落系统模板、可选 ownerTeamUuid、且 allowDelegation 自动开通 token-exchange grant`() {
            val sysTemplate = template().copy(allowDelegation = true)
            whenever(templateRepository.findByCode(1L, "customer-service", null)).thenReturn(null)
            whenever(templateRepository.findByCode(0L, "customer-service", null)).thenReturn(sysTemplate)
            whenever(identityRepository.ownerUserIdByUuid("mem-uuid-1")).thenReturn(6L)
            whenever(applicationAdminService.createApplication(anyString(), anyCreateReq())).thenReturn(secretResp())
            whenever(applicationAdminService.findServiceAccountMembershipId("777")).thenReturn(555L)
            whenever(identityRepository.nextId()).thenReturn(999L)

            val resp = service.instantiate(
                AgentInstantiateReq(
                    templateCode = "customer-service",
                    agentCode = "cs-bot",
                    displayName = "客服助手",
                    ownerTeamUuid = null,
                    ownerUserUuid = "mem-uuid-1",
                    externalAgentSystem = "lexcorp",
                    externalAgentId = "ext-new"
                )
            )

            assertEquals("agent-cs-bot", resp.clientId)
            val tenantCaptor = org.mockito.ArgumentCaptor.forClass(String::class.java)
            val appCaptor = org.mockito.ArgumentCaptor.forClass(net.uiam.authn.domain.req.ApplicationCreateReq::class.java)
            verify(applicationAdminService).createApplication(
                tenantCaptor.capture() ?: "",
                appCaptor.capture() ?: net.uiam.authn.domain.req.ApplicationCreateReq(
                    code = "placeholder",
                    name = "placeholder",
                    description = null,
                    appType = "SERVICE",
                    logoUrl = null,
                    homeUrl = null,
                    privacyUrl = null,
                    termsUrl = null
                )
            )
            assertEquals("1", tenantCaptor.value)
            assertTrue(
                appCaptor.value.grantTypes.contains("urn:ietf:params:oauth:grant-type:token-exchange"),
                "allowDelegation=true 模板必须自动开通 token-exchange grant"
            )
            verify(identityRepository, never()).ownerTeamIdByUuid(anyString())
        }

        @Test
        fun `应用创建返回缺少内部 ID 返回业务错误`() {
            stubHappyPath(secret = secretResp(internalId = null))

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
            assertTrue(ex.message!!.contains("内部ID"))
            verify(identityRepository, never()).insert(anyIdentityEntity())
        }

        @Test
        fun `SA membership 解析失败返回业务错误`() {
            stubHappyPath(membershipId = null)

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
            assertTrue(ex.message!!.contains("SA membership"))
            verify(roleService, never()).assignToMachine(555L, 11L, 9L, null)
            verify(identityRepository, never()).insert(anyIdentityEntity())
        }

        @Test
        fun `角色指派失败时事务内异常原样上抛且不落登记行`() {
            stubHappyPath()
            whenever(roleService.assignToMachine(555L, 11L, 9L, null))
                .thenThrow(IllegalStateException("role assignment failed"))

            assertThrows<IllegalStateException> { service.instantiate(req()) }

            verify(identityRepository, never()).insert(anyIdentityEntity())
        }
    }

    // ================================ 查询（Task 11 /admv1/agents 读侧） ================================

    /** 读取路径用的登记行（关联内部 id 齐全，供 uuid 反解）。 */
    private fun agentEntity(
        lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE,
        agentCode: String = "sales-bot"
    ) = AgentIdentityEntity(
        id = 99L,
        uuid = "agent-uuid",
        tenantId = 1L,
        applicationId = 777L,
        templateId = 55L,
        ownerTeamId = 5L,
        ownerUserId = 6L,
        lifecycleStatus = lifecycleStatus,
        displayName = "销售机器人",
        description = "负责销售线索跟进",
        agentCode = agentCode,
        createdAt = OffsetDateTime.parse("2026-09-06T10:15:30Z")
    )

    /** 关联内部 id → Ref 反解桩（读取路径逐行反解）。 */
    private fun stubRefResolution() {
        whenever(identityRepository.applicationUuidById(777L)).thenReturn("app-uuid")
        whenever(templateRepository.refById(55L)).thenReturn(
            AgentTemplateRef(uuid = "tpl-uuid", code = "data-export", name = "数据导出服务", version = "1.0.0")
        )
        whenever(identityRepository.ownerTeamRefById(5L))
            .thenReturn(OrganizationRef(uuid = "team-uuid", name = "销售团队"))
        whenever(identityRepository.ownerUserRefById(6L))
            .thenReturn(IdentityRef(uuid = "user-uuid", username = "张三"))
        whenever(tenantRepository.findTenantById(1L)).thenReturn(TenantEntity(id = 1L, uuid = "tenant-uuid"))
    }

    /** pageByFilter 的 matcher 组（可空 Condition 由 any 直接匹配 null）。 */
    private fun anyCondition(): Condition? = org.mockito.ArgumentMatchers.any(Condition::class.java)

    private fun anySortFields(): List<SortField<*>> =
        @Suppress("UNCHECKED_CAST")
        (org.mockito.ArgumentMatchers.any(List::class.java) as List<SortField<*>>?) ?: emptyList()

    @Nested
    @DisplayName("查询：getByUuid / pageByFilter（uuid 反解组装）")
    inner class Query {

        @Test
        fun `getByUuid 组装 Resp 且关联对象全部反解为嵌套 Ref`() {
            whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(agentEntity())
            stubRefResolution()

            val resp = service.getByUuid("agent-uuid")

            assertNotNull(resp)
            assertEquals("agent-uuid", resp.id)
            assertEquals(99L, resp.internalId)
            assertEquals("sales-bot", resp.agentCode)
            assertEquals("销售机器人", resp.displayName)
            assertEquals("ACTIVE", resp.lifecycleStatus)
            // 嵌套 Ref：template {uuid, code, name, version}
            assertEquals("tpl-uuid", resp.template?.uuid)
            assertEquals("data-export", resp.template?.code)
            assertEquals("数据导出服务", resp.template?.name)
            assertEquals("1.0.0", resp.template?.version)
            assertEquals(55L, resp.internalTemplateId)
            assertEquals("app-uuid", resp.applicationId)
            assertEquals(777L, resp.internalApplicationId)
            // 嵌套 Ref：owner {team, user}（uuid + name 反解富化）
            assertEquals("team-uuid", resp.owner?.team?.uuid)
            assertEquals("销售团队", resp.owner?.team?.name)
            assertEquals("user-uuid", resp.owner?.user?.uuid)
            assertEquals("张三", resp.owner?.user?.username)
            assertEquals("tenant-uuid", resp.tenantId)
            assertEquals(1L, resp.internalTenantId)
        }

        @Test
        fun `getByUuid 不存在返回 null`() {
            whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(null)

            assertNull(service.getByUuid("agent-uuid"))
        }

        @Test
        fun `pageByFilter 组装分页 Resp 且应用 uuid 批量反解`() {
            val page = PageResult.of(listOf(agentEntity()), 1L, 2L, 50L)
            whenever(
                identityRepository.pageByFilter(
                    org.mockito.ArgumentMatchers.anyLong(),
                    anyCondition(),
                    anySortFields(),
                    org.mockito.ArgumentMatchers.anyLong(),
                    org.mockito.ArgumentMatchers.anyLong()
                )
            ).thenReturn(page)
            whenever(identityRepository.applicationUuidsByIds(listOf(777L)))
                .thenReturn(mapOf(777L to "app-uuid"))
            whenever(templateRepository.refById(55L)).thenReturn(
                AgentTemplateRef(uuid = "tpl-uuid", code = "data-export", name = "数据导出服务", version = "1.0.0")
            )
            whenever(identityRepository.ownerTeamRefById(5L))
                .thenReturn(OrganizationRef(uuid = "team-uuid", name = "销售团队"))
            whenever(identityRepository.ownerUserRefById(6L))
                .thenReturn(IdentityRef(uuid = "user-uuid", username = "张三"))
            whenever(tenantRepository.findTenantById(1L)).thenReturn(TenantEntity(id = 1L, uuid = "tenant-uuid"))

            val result = service.pageByFilter(
                filter = "lifecycle_status==ACTIVE",
                q = "bot",
                sort = "agent_code",
                pageNum = 2,
                pageSize = 50
            )

            assertEquals(1, result.data.size)
            val resp = result.data.first()
            assertEquals("agent-uuid", resp.id)
            assertEquals("tpl-uuid", resp.template?.uuid)
            assertEquals("app-uuid", resp.applicationId)
            assertEquals("team-uuid", resp.owner?.team?.uuid)
            assertEquals("user-uuid", resp.owner?.user?.uuid)
            assertEquals("tenant-uuid", resp.tenantId)
            assertEquals(1L, result.pagination.total)
            assertEquals(2L, result.pagination.page)
            assertEquals(50L, result.pagination.size)
        }
    }

    // ================================ 更新（Task 11 治理元数据） ================================

    @Nested
    @DisplayName("更新：display_name/description/agent_code（撞码 40914）")
    inner class Update {

        @Test
        fun `update 变更治理元数据并返回最新 Resp`() {
            whenever(identityRepository.findByUuid("agent-uuid"))
                .thenReturn(agentEntity(agentCode = "sales-bot"))
            whenever(identityRepository.findByAgentCode(1L, "new-code")).thenReturn(null)
            stubRefResolution()

            val resp = service.update(
                "agent-uuid",
                AgentUpdateReq(displayName = "新名", description = "新描述", agentCode = "new-code")
            )

            assertEquals("new-code", resp.agentCode)
            assertEquals("新名", resp.displayName)
            assertEquals("新描述", resp.description)
            val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(identityRepository).update(captor.capture() ?: plainIdentityEntity())
            assertEquals("new-code", captor.value.agentCode)
            assertEquals("新名", captor.value.displayName)
            assertEquals("新描述", captor.value.description)
            assertEquals(9L, captor.value.updatedBy)
            assertNotNull(captor.value.updatedAt)
        }

        @Test
        fun `update agent_code 租户内撞码 40914 且不落库`() {
            whenever(identityRepository.findByUuid("agent-uuid"))
                .thenReturn(agentEntity(agentCode = "sales-bot"))
            whenever(identityRepository.findByAgentCode(1L, "new-code")).thenReturn(
                AgentIdentityEntity(id = 2L, uuid = "other-uuid", tenantId = 1L, agentCode = "new-code")
            )

            val ex = assertThrows<ProblemException> {
                service.update("agent-uuid", AgentUpdateReq(agentCode = "new-code"))
            }

            assertEquals(ErrorCodeEnum.AGENT_CODE_DUPLICATED.problemCode, ex.code)
            verify(identityRepository, never()).update(anyIdentityEntity())
        }

        @Test
        fun `update agent_code 与原值相同跳过唯一性预检`() {
            whenever(identityRepository.findByUuid("agent-uuid"))
                .thenReturn(agentEntity(agentCode = "sales-bot"))
            stubRefResolution()

            service.update("agent-uuid", AgentUpdateReq(agentCode = "sales-bot"))

            verify(identityRepository, never()).findByAgentCode(1L, "sales-bot")
        }

        @Test
        fun `update uuid 不存在 40418`() {
            whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(null)

            val ex = assertThrows<ProblemException> {
                service.update("agent-uuid", AgentUpdateReq(displayName = "新名"))
            }

            assertEquals(ErrorCodeEnum.AGENT_NOT_FOUND.problemCode, ex.code)
        }
    }
}
