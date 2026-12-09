package net.uiam.authn.flow.config

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.flow.controller.FlowInstanceController
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.engine.FlowBindingLoader
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.flow.engine.FlowLoginMethodAvailability
import net.uiam.authn.flow.engine.FlowLoginOptionsPort
import net.uiam.authn.flow.engine.FlowResolver
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.stage.IdentificationStageExecutor
import net.uiam.authn.flow.stage.MethodChooserStageExecutor
import net.uiam.authn.flow.stage.MfaValidateStageExecutor
import net.uiam.authn.flow.stage.TenantSelectionStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.FlowEnginePropertiesRegistration
import net.uiam.authn.flow.store.FlowSessionStore
import net.uiam.authn.flow.store.RedisFlowSessionStore
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.OidcClientDirectory
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.system.ITenantBaseService

/**
 * FlowEngineConfiguration 装配冒烟（task-11 fix B1/B2）：
 *
 * 真实 [FlowEngineConfiguration] + [FlowEnginePropertiesRegistration] 组装
 * AnnotationConfigApplicationContext 切片，环境依赖（仓储/服务/Redis）全 mock 供豆，
 * 验证 controller → FlowEngine 的注入链启动可用（B1 修复前这里
 * NoSuchBeanDefinitionException）：
 * - FlowEngine / FlowBindingLoader / FlowResolver / FlowPolicyEvaluator 可解析（B1）；
 * - FlowEngine.executors 映射以显式枚举键装配、覆盖全部 4 个 StageTypeEnum（B2，
 *   反射读私有字段——引擎按枚举查表，集合注入的 String bean 名键会永远 miss）；
 * - 会话存储 bean 唯一且为生产实现 [RedisFlowSessionStore]。
 *
 * 验证边界（如实说明）：AnnotationConfigApplicationContext 切片**无组件扫描**，
 * @Component/@Service 执行器与仓储由 TestConfig 手工供豆（模拟生产扫描结果）；
 * 生产环境由 Boot 主类 @SpringBootApplication 扫描根包 net.uiam 保证。
 */
class FlowEngineConfigurationTest {

    private lateinit var context: AnnotationConfigApplicationContext

    @AfterEach
    fun tearDown() {
        context.close()
    }

    private fun startContext() {
        context = AnnotationConfigApplicationContext(
            TestConfig::class.java,
            FlowEngineConfiguration::class.java,
            FlowEnginePropertiesRegistration::class.java,
        )
    }

    @Test
    fun `engine side beans resolve and controller injection chain is bootable`() {
        startContext()

        // B1 核心断言：修复前 FlowEngine 无 bean 定义，此处抛 NoSuchBeanDefinitionException
        assertNotNull(context.getBean(FlowEngine::class.java))
        assertNotNull(context.getBean(FlowBindingLoader::class.java))
        assertNotNull(context.getBean(FlowResolver::class.java))
        assertNotNull(context.getBean(FlowPolicyEvaluator::class.java))
        assertNotNull(context.getBean(FlowEngineProperties::class.java))

        // 控制器依赖解析：FlowInstanceController(engine) 在切片内可装配
        assertNotNull(context.getBean(FlowInstanceController::class.java))
    }

    @Test
    fun `every FlowEngine constructor dependency type is resolvable from context`() {
        startContext()

        val unresolvable = FlowEngine::class.java.constructors
            .flatMap { it.parameterTypes.toList() }
            .filter { it != Map::class.java }
            .distinct()
            .filterNot { type -> runCatching { context.getBean(type) }.isSuccess }
        assertTrue(
            unresolvable.isEmpty(),
            "FlowEngine 构造参数存在上下文不可解析类型: ${unresolvable.map { it.name }}",
        )
    }

    @Test
    fun `executor map is built with explicit enum keys covering all stage types`() {
        startContext()
        val engine = context.getBean(FlowEngine::class.java)

        val field = FlowEngine::class.java.getDeclaredField("executors")
        field.isAccessible = true
        @Suppress("UNCHECKED_CAST")
        val executors = field.get(engine) as Map<StageTypeEnum, Any>

        assertEquals(
            StageTypeEnum.entries.toSet(),
            executors.keys,
            "executors 映射必须显式以 StageTypeEnum 枚举为键且四类齐全（B2：集合注入键是 bean 名，引擎查表恒 miss）",
        )
        // 映射值是切片内注册的同一批执行器 bean（同引用装配，非新建实例）
        assertEquals(context.getBean(IdentificationStageExecutor::class.java), executors[StageTypeEnum.IDENTIFICATION])
        assertEquals(context.getBean(MfaValidateStageExecutor::class.java), executors[StageTypeEnum.MFA_VALIDATE])
        assertEquals(context.getBean(TenantSelectionStageExecutor::class.java), executors[StageTypeEnum.TENANT_SELECTION])
        assertEquals(context.getBean(MethodChooserStageExecutor::class.java), executors[StageTypeEnum.METHOD_CHOOSER])
    }

    @Test
    fun `session store bean is the production redis implementation`() {
        startContext()
        val stores = context.getBeansOfType(FlowSessionStore::class.java)
        assertEquals(1, stores.size, "会话存储实现必须唯一（生产 Redis，InMemory 仅测试手工构造）")
        assertInstanceOf(RedisFlowSessionStore::class.java, stores.values.single())
    }

    /**
     * 环境依赖供豆（全 mock / 真实执行器 + mock 依赖）。切片无组件扫描，
     * 生产侧 @Component/@Service 扫描结果在此以等价 bean 显式模拟。
     */
    @Configuration(proxyBeanMethods = false)
    open class TestConfig {

        @Bean
        open fun flowRepository(): AuthnFlowRepository = mock(AuthnFlowRepository::class.java)

        @Bean
        open fun appBindingRepo(): AuthnAppFlowBindingRepository = mock(AuthnAppFlowBindingRepository::class.java)

        @Bean
        open fun stageBindingRepo(): AuthnFlowStageBindingRepository = mock(AuthnFlowStageBindingRepository::class.java)

        @Bean
        open fun stageRepo(): AuthnStageRepository = mock(AuthnStageRepository::class.java)

        @Bean
        open fun policyBindingRepo(): AuthnFlowPolicyBindingRepository = mock(AuthnFlowPolicyBindingRepository::class.java)

        @Bean
        open fun policyRepo(): AuthnPolicyRepository = mock(AuthnPolicyRepository::class.java)

        @Bean
        open fun applicationRepository(): ApplicationRepository = mock(ApplicationRepository::class.java)

        @Bean
        open fun oidcClientDirectory(): OidcClientDirectory = mock(OidcClientDirectory::class.java)

        @Bean
        open fun spaceRepository(): SpaceRepository = mock(SpaceRepository::class.java)

        @Bean
        open fun systemConfigService(): ISystemConfigService = mock(ISystemConfigService::class.java)

        @Bean
        open fun spaceFeatureService(): ISpaceFeatureService = mock(ISpaceFeatureService::class.java)

        @Bean
        open fun flowSessionStore(): FlowSessionStore =
            RedisFlowSessionStore(mock(RedisTemplate::class.java) as RedisTemplate<String, String>)

        @Bean
        open fun identificationStageExecutor(tenantService: ITenantBaseService): IdentificationStageExecutor =
            IdentificationStageExecutor(mock(CrossTenantCredentialDiscovery::class.java), tenantService)

        @Bean
        open fun methodChooserStageExecutor(): MethodChooserStageExecutor =
            MethodChooserStageExecutor(mock(SocialLoginService::class.java), "")

        @Bean
        open fun mfaValidateStageExecutor(): MfaValidateStageExecutor =
            MfaValidateStageExecutor(mock(IMfaService::class.java))

        @Bean
        open fun tenantSelectionStageExecutor(): TenantSelectionStageExecutor = TenantSelectionStageExecutor()

        @Bean
        open fun flowLoginOptionsPort(): FlowLoginOptionsPort = FlowLoginOptionsPort { FlowLoginMethodAvailability() }

        @Bean
        open fun flowCreationRateLimiter(): net.uiam.authn.support.FlowCreationRateLimiter =
            net.uiam.authn.support.FlowCreationRateLimiter(
                mock(RedisTemplate::class.java) as RedisTemplate<String, String>,
                mock(net.uiam.authn.support.QrClientIpResolver::class.java),
                30L,
            )

        @Bean
        open fun membershipBaseService(): IMembershipBaseService = mock(IMembershipBaseService::class.java)

        @Bean
        open fun tenantService(): ITenantBaseService = mock(ITenantBaseService::class.java)

        @Bean
        open fun mfaService(): IMfaService = mock(IMfaService::class.java)

        @Bean
        open fun tokenService(): ITokenService = mock(ITokenService::class.java)

        @Bean
        open fun eventPublisher(): ApplicationEventPublisher = mock(ApplicationEventPublisher::class.java)

        @Bean
        open fun loginAttemptTracker(): RedisLoginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)

        @Bean
        open fun loginAttemptService(): ILoginAttemptService = mock(ILoginAttemptService::class.java)

        @Bean
        open fun loginSecurityProperties(): LoginSecurityProperties = LoginSecurityProperties()

        @Bean
        open fun flowInstanceController(
            engine: FlowEngine,
            creationRateLimiter: net.uiam.authn.support.FlowCreationRateLimiter,
        ): FlowInstanceController = FlowInstanceController(engine, creationRateLimiter)
    }
}
