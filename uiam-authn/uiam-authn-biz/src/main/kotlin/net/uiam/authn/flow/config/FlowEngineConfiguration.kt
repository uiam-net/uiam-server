package net.uiam.authn.flow.config

import org.springframework.context.ApplicationEventPublisher
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.flow.engine.FlowBindingLoader
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.flow.engine.FlowLoginOptionsPort
import net.uiam.authn.flow.engine.FlowResolver
import net.uiam.authn.flow.domain.enums.StageTypeEnum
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
import net.uiam.authn.flow.store.FlowSessionStore
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.OidcClientDirectory
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.system.ITenantBaseService

/**
 * 认证 flow 引擎装配（task-11 fix B1/B2）
 *
 * 组件扫描已覆盖的 bean 不在此重复注册（重复 @Bean 会产生同名冲突，启动即失败）：
 * - 4 个 [net.uiam.authn.flow.stage.AuthnStageExecutor] 执行器：task-9 起 @Component；
 * - [net.uiam.authn.flow.engine.SpaceScopedLoginOptionsPort]（终审 I3 的
 *   FlowLoginOptionsPort 生产实现）与 [net.uiam.authn.support.FlowCreationRateLimiter]
 *   （终审 I4）：@Component；
 * - 会话存储 [net.uiam.authn.flow.store.RedisFlowSessionStore]：@Service
 *   （生产实现；[net.uiam.authn.flow.store.InMemoryFlowSessionStore] 无注解，仅测试手工构造）；
 * - [FlowEngineProperties]：经 [net.uiam.authn.flow.store.FlowEnginePropertiesRegistration]
 *   的 @EnableConfigurationProperties 注册；
 * - 仓储/既有服务（membership / tenant / mfa / token / 登录尝试）各自 @Repository / @Service。
 *
 * 本配置类只补齐无注解的引擎侧装配缺口：[FlowBindingLoader] / [FlowPolicyEvaluator] /
 * [FlowResolver] / [FlowEngine]（此前无 Spring bean 注册，FlowInstanceController 注入
 * FlowEngine 启动即 NoSuchBeanDefinitionException）。
 *
 * B2：执行器映射在 [flowEngine] 内以字面 mapOf 显式构造（枚举键），
 * 不用 Map 集合注入——集合注入的键是 bean 名（String），引擎按 [StageTypeEnum]
 * 查表会永远 miss。
 *
 * proxyBeanMethods=false：同 [net.uiam.authn.config.SecurityConfig]——
 * Boot 4.1 下 CGLIB 增强的 Kotlin 配置类丢主构造元数据；@Bean 间依赖全部走方法参数注入。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Configuration(proxyBeanMethods = false)
open class FlowEngineConfiguration {

    @Bean
    open fun flowPolicyEvaluator(): FlowPolicyEvaluator = FlowPolicyEvaluator()

    @Bean
    open fun flowBindingLoader(
        stageBindingRepo: AuthnFlowStageBindingRepository,
        stageRepo: AuthnStageRepository,
        policyBindingRepo: AuthnFlowPolicyBindingRepository,
        policyRepo: AuthnPolicyRepository,
    ): FlowBindingLoader = FlowBindingLoader(stageBindingRepo, stageRepo, policyBindingRepo, policyRepo)

    /**
     * [FlowResolver] 的 appInternalIdResolver 函数端口接线：clientId/app_uuid →
     * application 内部雪花 id。复用 [ApplicationRepository] 既有查询（不新增仓储方法）：
     * - [ApplicationRepository.findAppByClientId]：client_id 全局唯一跨租户查询（runWithoutTenantFilter），
     *   deleted_at IS NULL——OAuth 自然键语义与该仓储既有用法一致；
     * - [ApplicationRepository.findAppByUuid]：uuid 查询（租户上下文存在时按租户过滤，
     *   匿名入口无上下文则不过滤），兜底 FlowInstanceCreateReq.app_uuid 入口；
     * 两者均未命中 → null = 无应用绑定，解析器按默认流程继续（见 FlowResolver 文档）。
     */
    @Bean
    open fun flowResolver(
        flowRepo: AuthnFlowRepository,
        appBindingRepo: AuthnAppFlowBindingRepository,
        applicationRepository: ApplicationRepository,
    ): FlowResolver = FlowResolver(flowRepo, appBindingRepo) { appKey ->
        applicationRepository.findAppByClientId(appKey)?.id
            ?: applicationRepository.findAppByUuid(appKey)?.id
    }

    @Bean
    open fun flowEngine(
        store: FlowSessionStore,
        bindingLoader: FlowBindingLoader,
        resolver: FlowResolver,
        identificationStageExecutor: IdentificationStageExecutor,
        methodChooserStageExecutor: MethodChooserStageExecutor,
        mfaValidateStageExecutor: MfaValidateStageExecutor,
        tenantSelectionStageExecutor: TenantSelectionStageExecutor,
        policyEvaluator: FlowPolicyEvaluator,
        membershipBaseService: IMembershipBaseService,
        tenantService: ITenantBaseService,
        mfaService: IMfaService,
        tokenService: ITokenService,
        eventPublisher: ApplicationEventPublisher,
        props: FlowEngineProperties,
        loginAttemptTracker: RedisLoginAttemptTracker,
        loginAttemptService: ILoginAttemptService,
        loginSecurityProperties: LoginSecurityProperties,
        loginOptionsPort: FlowLoginOptionsPort,
        oidcClientDirectory: OidcClientDirectory,
        spaceRepository: SpaceRepository,
        systemConfigService: ISystemConfigService,
        spaceFeatureService: ISpaceFeatureService,
    ): FlowEngine = FlowEngine(
        store = store,
        bindingLoader = bindingLoader,
        resolver = resolver,
        // B2：显式枚举键映射（执行器 bean 由组件扫描提供，此处逐个注入后装配）
        executors = mapOf(
            StageTypeEnum.IDENTIFICATION to identificationStageExecutor,
            StageTypeEnum.MFA_VALIDATE to mfaValidateStageExecutor,
            StageTypeEnum.TENANT_SELECTION to tenantSelectionStageExecutor,
            StageTypeEnum.METHOD_CHOOSER to methodChooserStageExecutor,
        ),
        policyEvaluator = policyEvaluator,
        membershipBaseService = membershipBaseService,
        tenantService = tenantService,
        mfaService = mfaService,
        tokenService = tokenService,
        eventPublisher = eventPublisher,
        props = props,
        loginAttemptTracker = loginAttemptTracker,
        loginAttemptService = loginAttemptService,
        loginSecurityProperties = loginSecurityProperties,
        loginOptionsPort = loginOptionsPort,
        oidcClientDirectory = oidcClientDirectory,
        spaceRepository = spaceRepository,
        systemConfigService = systemConfigService,
        spaceFeatureService = spaceFeatureService,
    )
}
