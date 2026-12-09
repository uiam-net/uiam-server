package net.uiam.authn.flow.engine

import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.resp.MethodOptionResp
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.context.RequestContext
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService

/**
 * stage 描述符 method_options 装配测试（终审 I3 修复）：
 *
 * IDENTIFICATION / METHOD_CHOOSER 的 payload 不再硬编码，改由 [FlowLoginOptionsPort]
 * 按会话空间作用域解析既有登录方式可用性（connector 可用列表 + passkey/qr 开关）；
 * stage config 的 `methods` 数组可收窄（缺省 = 全部可用项），config 解析失败按缺省
 * + warn（不 fail 登录）。
 *
 * 端口 mock（聚焦引擎装配语义）；生产端口实现的行为见 [SpaceScopedLoginOptionsPortTest]。
 */
class FlowEngineMethodOptionsTest {

    private val store = InMemoryFlowSessionStore()
    private val loginOptionsPort = mock(FlowLoginOptionsPort::class.java)

    private val flowId = 9001770000000002001L
    private val flowSlug = "default-authentication"
    private val stageId = 9001770000000002011L
    private val bindingId = 9001770000000002031L
    private val bindingUuid = "0198aaaa-7f01-7def-9001-000000020031"

    private fun stage(stageType: StageTypeEnum, config: String? = null) = AuthnStageEntity(
        id = stageId, uuid = "stage-uuid-$stageId", tenantId = 0, name = "测试阶段",
        stageType = stageType.name, config = config, enabled = true,
    )

    private fun engine(stageType: StageTypeEnum, config: String? = null): FlowEngine {
        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(
            AuthnFlowEntity(
                id = flowId, uuid = "0198aaaa-7f01-7def-9001-000000020001", tenantId = 0, slug = flowSlug,
                name = "默认登录流程", designation = "AUTHENTICATION", enabled = true, system = true,
            )
        )

        val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
        `when`(stageBindingRepo.listByFlowOrdered(flowId)).thenReturn(
            listOf(
                AuthnFlowStageBindingEntity(
                    id = bindingId, uuid = bindingUuid, tenantId = 0,
                    flowId = flowId, stageId = stageId, orderNum = 10,
                )
            )
        )
        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageId)).thenReturn(stage(stageType, config))
        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByStageBinding(bindingId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())

        return FlowEngine(
            store = store,
            bindingLoader = FlowBindingLoader(
                stageBindingRepo, stageRepo, policyBindingRepo, mock(AuthnPolicyRepository::class.java)
            ),
            resolver = FlowResolver(flowRepo, mock(AuthnAppFlowBindingRepository::class.java)) { null },
            executors = emptyMap(),
            policyEvaluator = FlowPolicyEvaluator(),
            membershipBaseService = mock(IMembershipBaseService::class.java),
            tenantService = mock(ITenantBaseService::class.java),
            mfaService = mock(IMfaService::class.java),
            tokenService = mock(ITokenService::class.java),
            eventPublisher = mock(ApplicationEventPublisher::class.java),
            props = FlowEngineProperties(),
            loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java),
            loginAttemptService = mock(ILoginAttemptService::class.java),
            loginSecurityProperties = LoginSecurityProperties(),
            loginOptionsPort = loginOptionsPort,
        )
    }

    private fun start(stageType: StageTypeEnum, config: String? = null) =
        engine(stageType, config).start(FlowInstanceCreateReq(flowSlug = flowSlug))

    /** 全可用口径（有社交 + passkey 开 + qr 开） */
    private fun stubAvailability(spaceInternalId: Long?, vararg connectors: String) {
        `when`(loginOptionsPort.resolve(spaceInternalId)).thenReturn(
            FlowLoginMethodAvailability(connectorTypes = connectors.toList(), passkeyEnabled = true, qrEnabled = true)
        )
    }

    @Test
    fun `identification payload carries social options for space with connectors`() {
        RequestContext.setSpaceId(5L)
        try {
            stubAvailability(5L, "google", "wecom")
            val started = start(StageTypeEnum.IDENTIFICATION)

            val options = started.currentStage?.payload?.methodOptions.orEmpty()
            assertEquals(
                listOf("PASSWORD", "PASSKEY", "QR", "SOCIAL", "SOCIAL"),
                options.map { it.type },
                "有 connector 配置的空间 IDENTIFICATION payload 必须露出 SOCIAL 选项（终审 I3）",
            )
            assertEquals(
                listOf("google", "wecom"),
                options.filter { it.connectorType != null }.map { it.connectorType },
                "SOCIAL 选项必须携带 connector_type",
            )
        } finally {
            RequestContext.clear()
        }
    }

    @Test
    fun `passkey gated by space switch`() {
        RequestContext.setSpaceId(6L)
        try {
            `when`(loginOptionsPort.resolve(6L)).thenReturn(
                FlowLoginMethodAvailability(connectorTypes = emptyList(), passkeyEnabled = false, qrEnabled = true)
            )
            val started = start(StageTypeEnum.METHOD_CHOOSER)

            val types = started.currentStage?.payload?.methodOptions.orEmpty().map { it.type }
            assertTrue(!types.contains("PASSKEY"), "空间 passkey 关闭时不得下发 PASSKEY 选项")
            assertEquals(listOf("PASSWORD", "QR"), types)
        } finally {
            RequestContext.clear()
        }
    }

    @Test
    fun `method chooser payload assembled from same availability source`() {
        RequestContext.setSpaceId(7L)
        try {
            stubAvailability(7L, "github")
            val started = start(StageTypeEnum.METHOD_CHOOSER)

            assertEquals(
                listOf("PASSWORD", "PASSKEY", "QR", "SOCIAL"),
                started.currentStage?.payload?.methodOptions.orEmpty().map { it.type },
            )
            assertEquals(
                "github",
                started.currentStage?.payload?.methodOptions.orEmpty().lastOrNull()?.connectorType,
            )
        } finally {
            RequestContext.clear()
        }
    }

    @Test
    fun `stage config methods array narrows options`() {
        RequestContext.setSpaceId(8L)
        try {
            stubAvailability(8L, "google", "wecom")
            val started = start(StageTypeEnum.IDENTIFICATION, config = """{"methods":["PASSWORD","QR"]}""")

            assertEquals(
                listOf("PASSWORD", "QR"),
                started.currentStage?.payload?.methodOptions.orEmpty().map { it.type },
                "config.methods 收窄必须生效（缺省=全部可用项）",
            )
        } finally {
            RequestContext.clear()
        }
    }

    @Test
    fun `invalid stage config falls back to defaults without failing login`() {
        stubAvailability(null, "google")
        val started = start(StageTypeEnum.IDENTIFICATION, config = """{"methods": not-valid-json""")

        assertEquals(
            listOf("PASSWORD", "PASSKEY", "QR", "SOCIAL"),
            started.currentStage?.payload?.methodOptions.orEmpty().map { it.type },
            "config 解析失败必须按缺省（全部可用项）下发且不抛错",
        )
    }

    @Test
    fun `config without methods key keeps full availability`() {
        stubAvailability(null, "google")
        val started = start(StageTypeEnum.IDENTIFICATION, config = """{"other_key":true}""")

        assertEquals(
            listOf("PASSWORD", "PASSKEY", "QR", "SOCIAL"),
            started.currentStage?.payload?.methodOptions.orEmpty().map { it.type },
        )
    }
}
