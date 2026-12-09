package net.uiam.authn.flow.engine

import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDateTime
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.UserInfo
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.FlowMethodTypeEnum
import net.uiam.authn.flow.domain.enums.FlowStateEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.domain.resp.FlowRefResp
import net.uiam.authn.flow.domain.resp.FlowTenantRef
import net.uiam.authn.flow.domain.resp.FlowTokenResultResp
import net.uiam.authn.flow.domain.resp.MethodOptionResp
import net.uiam.authn.flow.domain.resp.StageDescriptor
import net.uiam.authn.flow.domain.resp.StageLaunchResp
import net.uiam.authn.flow.domain.resp.StagePayload
import net.uiam.authn.flow.policy.FlowAppEval
import net.uiam.authn.flow.policy.FlowEvalContext
import net.uiam.authn.flow.policy.FlowFlowEval
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.policy.FlowTenantRefView
import net.uiam.authn.flow.policy.FlowUserEval
import net.uiam.authn.flow.stage.AuthnStageExecutor
import net.uiam.authn.flow.stage.MethodChooserStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.FlowSessionStore
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.OidcClientApplicationRow
import net.uiam.authn.service.OidcClientDirectory
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runAsSystem
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.exception.AccountLockedException
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper

/**
 * binding 推进的结论（[FlowEngine.advanceToNextExecutable] 产出）
 */
private sealed interface AdvanceOutcome {
    /** 下一个可执行 binding（REQUIRE 全满足） */
    data class Next(val view: BindingView) : AdvanceOutcome

    /** 推进途中被 DENY policy 拦截 → 终止 flow */
    data class Denied(val reason: String) : AdvanceOutcome

    /** 无剩余可执行 binding */
    data object Exhausted : AdvanceOutcome
}

/**
 * 认证 flow 编排引擎（task-10，spec §三/§六）
 *
 * 引擎只做编排，业务规则全部复用既有服务：
 * - stage 执行委托 [AuthnStageExecutor]（task-9：验密发现 / MFA 验码 / 候选确认 / 社交启动）；
 * - REQUIRE / DENY 策略评估只在引擎的 binding 推进处（裁决 #1），
 *   评估上下文由 [buildEvalContext] 从 [FlowSessionState] 装配；
 * - 会话读写委托 [FlowSessionStore]（Redis 生产 / 内存测试），滑动 TTL 每次交互续期，
 *   总寿命硬上限 [FlowSessionState.hardExpiresAt] 由引擎判定（超期即作废，不可滑动续）；
 * - 单 stage 重试封顶 [FlowEngineProperties.maxStageRetries]：计数先于执行自增并在
 *   失败时落盘（Redis 侧跨请求累积），超限作废会话——6 位验证码的在线爆破面收口；
 * - token 签发调用形状照抄 IdentityLoginServiceImpl.performLogin §2
 *   （clientId=`{tenant.code}-login-client` + identity_uuid extraClaims）。
 *
 * 审计：[FlowLifecycleEvent] 在 STARTED / STAGE_PASSED / STAGE_SKIPPED /
 * FLOW_COMPLETED / DENIED / RETRY_LIMIT / FLOW_EXPIRED 处发布（纯值对象，
 * 监听器接入不在本期，发布前落日志）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
class FlowEngine(
    private val store: FlowSessionStore,
    private val bindingLoader: FlowBindingLoader,
    private val resolver: FlowResolver,
    private val executors: Map<StageTypeEnum, AuthnStageExecutor>,
    private val policyEvaluator: FlowPolicyEvaluator,
    private val membershipBaseService: IMembershipBaseService,
    private val tenantService: ITenantBaseService,
    private val mfaService: IMfaService,
    private val tokenService: ITokenService,
    private val eventPublisher: ApplicationEventPublisher,
    private val props: FlowEngineProperties,
    private val loginAttemptTracker: RedisLoginAttemptTracker,
    private val loginAttemptService: ILoginAttemptService,
    private val loginSecurityProperties: LoginSecurityProperties,
    private val loginOptionsPort: FlowLoginOptionsPort,
    private val oidcClientDirectory: OidcClientDirectory?,
    private val spaceRepository: SpaceRepository?,
    private val systemConfigService: ISystemConfigService?,
    private val spaceFeatureService: ISpaceFeatureService?,
) {

    /** 向后兼容既有 15 参构造（无 client/space/self-signup 解析的单元测试） */
    constructor(
        store: FlowSessionStore,
        bindingLoader: FlowBindingLoader,
        resolver: FlowResolver,
        executors: Map<StageTypeEnum, AuthnStageExecutor>,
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
    ) : this(
        store = store,
        bindingLoader = bindingLoader,
        resolver = resolver,
        executors = executors,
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
        oidcClientDirectory = null,
        spaceRepository = null,
        systemConfigService = null,
        spaceFeatureService = null,
    )

    private data class StartContext(
        val client: OidcClientApplicationRow?,
        val tenantInternalId: Long?,
        val tenantCode: String?,
        val tenantName: String?,
        val lockedTenantInternalId: Long?,
        val spaceInternalId: Long?,
        val spaceUuid: String?,
    )

    private val logger = LoggerFactory.getLogger(FlowEngine::class.java)
    private val secureRandom = SecureRandom()

    /** stage config（JSON 原文）解析：Jackson 3 + KotlinModule，与 FlowAdminServiceImpl 同构 */
    private val objectMapper: ObjectMapper = JsonMapper.builder().findAndAddModules().build()

    /**
     * 创建 flow 会话（spec §6.2 POST /v1/authn/flow-instances 的引擎入口）
     *
     * 顺序：上下文解析（client/tenant/space/lock）→ flow 选择解析 → 装载 bindings →
     * flow 级 DENY policy 评估（不满足即 DENIED，不产生会话）→ 从头推进 REQUIRE → 落会话返回当前步骤。
     */
    fun start(req: FlowInstanceCreateReq): FlowInstanceResp {
        val startCtx = resolveStartContext(req)
        val flow = resolver.resolve(
            req,
            startCtx.tenantInternalId ?: startCtx.client?.tenantId ?: RequestContext.getTenantId(),
        )
        val bindings = bindingLoader.load(requireFlowInternalId(flow))

        val state = newState(req, flow, startCtx)

        // flow 级 DENY policy：条件不满足 → 终止（不创建会话）
        val flowPolicies = bindingLoader.loadFlowPolicies(state.flowInternalId)
        if (flowPolicies.isNotEmpty()) {
            val verdict = policyEvaluator.evaluate(flowPolicies, buildEvalContext(state))
            if (verdict.denied) {
                return denied(state, verdict.failureNames.joinToString(FAILURE_NAME_SEPARATOR), publishEvent = true)
            }
        }

        return when (val outcome = advanceToNextExecutable(state, bindings, 0)) {
            is AdvanceOutcome.Denied -> denied(state, outcome.reason, publishEvent = true)
            // 确无任何可执行 binding → 配置错误，按 DENIED 终止（默认 flow 首步必执行，正常配置不至此）
            AdvanceOutcome.Exhausted -> denied(state, "流程未配置任何可执行阶段", publishEvent = true)
            is AdvanceOutcome.Next -> {
                state.currentBindingUuid = outcome.view.bindingUuid
                store.create(state, props.slidingTtl)
                publish(FlowLifecycleEvents.STARTED, state, state.currentBindingUuid, null)
                pendingResp(state, outcome.view)
            }
        }
    }

    /**
     * 恢复会话（刷新页面 / 断点续登）：返回当前步骤描述；已完成会话返回 COMPLETED
     * （token 一次性下发，不重放 result）
     */
    fun load(token: String): FlowInstanceResp {
        val state = requireActive(token)
        val bindingUuid = state.currentBindingUuid
            ?: return FlowInstanceResp(
                flowToken = state.flowToken,
                state = FlowStateEnum.COMPLETED.name,
                flow = flowRef(state),
                passedEvidence = state.passedEvidence.toList(),
            )
        val bindings = bindingLoader.load(state.flowInternalId)
        val view = bindings.firstOrNull { it.bindingUuid == bindingUuid }
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "绑定不存在")
        return pendingResp(state, view)
    }

    /**
     * 执行当前 stage（spec §6.2 POST /v1/authn/flow-instances/{flowToken}/stages/{bindingUuid}）
     */
    fun executeStage(token: String, bindingUuid: String, req: StageExecuteReq): FlowInstanceResp {
        val state = requireActive(token)
        if (bindingUuid != state.currentBindingUuid) {
            throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "提交与当前步骤不符")
        }
        val bindings = bindingLoader.load(state.flowInternalId)
        val view = bindings.firstOrNull { it.bindingUuid == bindingUuid }
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "绑定不存在")
        val currentIndex = bindings.indexOfFirst { it.bindingUuid == bindingUuid }

        val stageType = StageTypeEnum.valueOf(view.stage.stageType)
        val executor = executors[stageType]
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "未实现的阶段类型: %s", stageType.name)
        val identifier = req.identifier

        // 防爆破锁定门槛（与 loginAcrossTenants 同口径，先于一切计数）：跨会话锁定靠
        // loginAttemptTracker，会话内 stageRetries 上限并存，两层语义有意不合并
        if (stageType == StageTypeEnum.IDENTIFICATION &&
            !identifier.isNullOrBlank() &&
            loginAttemptTracker.isLocked(identifier)
        ) {
            throw AccountLockedException(loginAttemptTracker.getRemainingLockTime(identifier))
        }

        // 重试计数先于执行自增：第 maxStageRetries+1 次提交无论对错都拒绝并作废会话
        val retries = (state.stageRetries[bindingUuid] ?: 0) + 1
        state.stageRetries[bindingUuid] = retries
        if (retries > props.maxStageRetries) {
            store.delete(token)
            publish(FlowLifecycleEvents.RETRY_LIMIT, state, bindingUuid, "retries=$retries")
            throwError(ErrorCodeEnum.FLOW_RETRY_LIMIT, "阶段失败重试超限，会话已作废")
        }

        // 1A：IDENTIFICATION 允许直接携带 method（social:<type> / passkey / qr / password）启动替代方式
        val requestedMethod = req.method?.trim()?.takeIf { it.isNotEmpty() }
        if (stageType == StageTypeEnum.IDENTIFICATION &&
            requestedMethod != null &&
            !(requestedMethod == FlowMethodTypeEnum.PASSWORD.wire &&
                (!req.identifier.isNullOrBlank() || !req.password.isNullOrBlank()))
        ) {
            val methodChooser = executors[StageTypeEnum.METHOD_CHOOSER] as? MethodChooserStageExecutor
                ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "未实现的方法启动器")
            val launch = try {
                methodChooser.launchMethod(state, requestedMethod)
            } catch (ex: Exception) {
                store.save(state, props.slidingTtl)
                throw ex
            }
            store.save(state, props.slidingTtl)
            return pendingResp(state, view, launchOverride = launch)
        }

        val result = try {
            executor.execute(state, view.stage, req)
        } catch (ex: Exception) {
            // 验密失败与 loginAcrossTenants 同口径计入跨会话防爆破（仅凭据错误计数，
            // 协议错误不计数）；MFA_VALIDATE 失败不接 tracker——现状 MFA 验码失败走
            // pending-token 会话级计数（AuthController.verifyMfa），同位语义是 stageRetries
            if (stageType == StageTypeEnum.IDENTIFICATION &&
                ex is ProblemException &&
                ex.code == ErrorCodeEnum.INVALID_CREDENTIALS.problemCode
            ) {
                onIdentificationFailure(state, identifier, ex.message ?: "用户名或密码错误")
            }
            // 失败也要落盘重试计数（store 侧状态对象与内存不同引用，Redis 实现尤其如此）
            store.save(state, props.slidingTtl)
            throw ex
        }
        // 识别成功清除失败记录（含多命中进选择态，同 loginAcrossTenants 多命中分支）
        if (stageType == StageTypeEnum.IDENTIFICATION) {
            identifier?.let { loginAttemptTracker.loginSucceeded(it) }
        }

        // METHOD_CHOOSER 是路由型 stage：password → 切 IDENTIFICATION；社交/QR/Passkey → 原地返回 launch
        if (stageType == StageTypeEnum.METHOD_CHOOSER) {
            val launch = result.launch
                ?: return routeToIdentification(state, bindings, bindingUuid)
            store.save(state, props.slidingTtl)
            return pendingResp(state, view, launchOverride = launch)
        }

        // 证据 / 识别结果合并进会话（执行器不写状态，引擎合并）
        state.passedEvidence += result.evidence.map { it.name }
        result.identifiedMembershipInternalId?.let { state.identifiedMembershipInternalId = it }
        result.identifiedUserInternalId?.let { state.identifiedUserInternalId = it }
        if (result.tenantCandidates.isNotEmpty()) {
            state.tenantCandidates = result.tenantCandidates
        }
        if (AuthnEvidenceEnum.TENANT_SELECTED.name in state.passedEvidence) {
            // 候选已选定（FlowSessionState 契约：选中后清空）
            state.tenantCandidates = emptyList()
            // C1a（终审）：user id ≡ membership id 同口径回填（与 IdentificationStageExecutor /
            // Task 9 裁决一致）——多命中路径 IDENTIFICATION 不产出 user id，选择后不回填会
            // 使 user=null、REQUIRE user.mfaEnabled fail-closed 跳过 MFA（legacy 在选择后
            // performLogin(passwordVerified=true) 强制补验，引擎不得跳过）
            result.identifiedMembershipInternalId?.let { state.identifiedUserInternalId = it }
        }
        publish(FlowLifecycleEvents.STAGE_PASSED, state, bindingUuid, stageType.name)

        store.save(state, props.slidingTtl)
        return advanceAndRespond(state, bindings, currentIndex + 1)
    }

    /**
     * 替代认证方式的主因子证据回填（spec §6.3：社交 / QR / Passkey 在外部端点
     * 验证通过后，由接线层调用；与 executeStage 尾部同一推进逻辑，含 REQUIRE 重评）
     *
     * 尾段命中 MFA_VALIDATE → 返回 continuation（PENDING + MFA 步骤）；无需补验 → COMPLETED。
     *
     * 重复回填守卫（修复轮 1 H2，终审 I1 收窄）：会话已含任何主因子链路证据
     * （PRIMARY_FACTOR_PASSED / PASSWORD_PASSED / MFA_PASSED / TENANT_SELECTED）即拒绝
     * （同 FLOW_STAGE_INVALID 口径，文案沿用）——mid-flight 会话（账密已过、停在
     * mfa_validate 等）不得被回填覆盖已识别身份，也不得借回填从 currentIndex+1 推进
     * 绕过当前 binding 自身的策略门；fresh 会话重放端点亦不得二次推进/二次签发
     * （completion 的 token 一次性语义与 executeStage 的重试计数在此对齐）。
     */
    fun recordPrimaryFactor(token: String, membershipInternalId: Long, userInternalId: Long): FlowInstanceResp {
        val state = requireActive(token)
        if (PRIMARY_FACTOR_EVIDENCES.any { it in state.passedEvidence }) {
            throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "主因子证据已存在")
        }
        val currentUuid = state.currentBindingUuid
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "流程已结束")
        val bindings = bindingLoader.load(state.flowInternalId)
        val currentIndex = bindings.indexOfFirst { it.bindingUuid == currentUuid }
        if (currentIndex < 0) {
            // 会话指向的绑定已不在流程中（配置变更等）：拒绝而非从 0 重推（审查 L1）
            throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "提交与当前步骤不符")
        }
        state.lockedTenantInternalId?.let { lockedTenantId ->
            val membership = membershipBaseService.getById(membershipInternalId)
                ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在: $membershipInternalId")
            if (membership.internalTenantId != lockedTenantId) {
                throwError(ErrorCodeEnum.ACCESS_DENIED, "成员所属租户与当前锁定租户不符")
            }
        }

        state.passedEvidence += AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name
        state.identifiedMembershipInternalId = membershipInternalId
        state.identifiedUserInternalId = userInternalId
        publish(FlowLifecycleEvents.STAGE_PASSED, state, currentUuid, "PRIMARY_FACTOR 回填")

        store.save(state, props.slidingTtl)
        return advanceAndRespond(state, bindings, currentIndex + 1)
    }

    /**
     * 装配策略评估上下文（binding 推进处的 REQUIRE/DENY 评估入参）
     *
     * user 侧数据仅在主因子识别后注入（之前为 null）：mfaEnabled 查 IMfaService
     * （与现状 isMfaEnabled 分支同源）、username 取 membership。space 侧 v1 未注入
     * 解析依赖，恒 null（space 作用域策略按 fail-closed 跳过）。
     */
    fun buildEvalContext(state: FlowSessionState): FlowEvalContext {
        val user = state.identifiedUserInternalId?.let { userId ->
            val membership = state.identifiedMembershipInternalId?.let { membershipBaseService.getById(it) }
            FlowUserEval(
                mfaEnabled = mfaService.isMfaEnabled(userId),
                username = membership?.username.orEmpty(),
            )
        }
        val tenant = state.tenantInternalId?.let { tenantService.getById(it) }?.let {
            FlowTenantRefView(uuid = it.id.orEmpty(), code = it.code, name = it.name)
        }
        return FlowEvalContext(
            user = user,
            tenant = tenant,
            space = null,
            app = FlowAppEval(clientId = state.appClientId, uuid = state.appUuid),
            clientIp = state.clientIp,
            userAgent = state.userAgent,
            flow = FlowFlowEval(
                tenantCandidates = state.tenantCandidates.size,
                evidence = state.passedEvidence.toSet(),
            ),
        )
    }

    // ---------- 内部：推进与收尾 ----------

    /**
     * 从 [startIndex] 起逐 binding 评估策略（裁决 #1：评估只在引擎）：
     * - DENY 不满足 → [AdvanceOutcome.Denied]（终止 flow）；
     * - REQUIRE 不满足 → 跳过该 binding（STAGE_SKIPPED 事件），继续下一个；
     * - 命中 → [AdvanceOutcome.Next]；无剩余 → [AdvanceOutcome.Exhausted]
     *   （调用方决定收尾语义：start 处=配置错误 DENIED，推进处=完成）。
     */
    private fun advanceToNextExecutable(
        state: FlowSessionState,
        bindings: List<BindingView>,
        startIndex: Int,
    ): AdvanceOutcome {
        for (index in startIndex until bindings.size) {
            val view = bindings[index]
            val verdict = policyEvaluator.evaluate(view.policies, buildEvalContext(state))
            if (verdict.denied) {
                return AdvanceOutcome.Denied(verdict.failureNames.joinToString(FAILURE_NAME_SEPARATOR))
            }
            if (!verdict.requirementSatisfied) {
                publish(
                    FlowLifecycleEvents.STAGE_SKIPPED,
                    state,
                    view.bindingUuid,
                    "未满足: ${verdict.failureNames.joinToString(FAILURE_NAME_SEPARATOR)}",
                )
                continue
            }
            return AdvanceOutcome.Next(view)
        }
        return AdvanceOutcome.Exhausted
    }

    /** executeStage / recordPrimaryFactor 共用的推进收尾（save 已由调用方完成） */
    private fun advanceAndRespond(
        state: FlowSessionState,
        bindings: List<BindingView>,
        fromIndex: Int,
    ): FlowInstanceResp = when (val outcome = advanceToNextExecutable(state, bindings, fromIndex)) {
        is AdvanceOutcome.Denied -> denied(state, outcome.reason, publishEvent = true)
        AdvanceOutcome.Exhausted -> complete(state)
        is AdvanceOutcome.Next -> {
            state.currentBindingUuid = outcome.view.bindingUuid
            store.save(state, props.slidingTtl)
            pendingResp(state, outcome.view)
        }
    }

    /** METHOD_CHOOSER 选 password 后切到 IDENTIFICATION binding */
    private fun routeToIdentification(
        state: FlowSessionState,
        bindings: List<BindingView>,
        chooserBindingUuid: String,
    ): FlowInstanceResp {
        val identification = bindings.firstOrNull { it.stage.stageType == StageTypeEnum.IDENTIFICATION.name }
            ?: throwError(ErrorCodeEnum.FLOW_STAGE_INVALID, "流程未配置账密识别阶段")
        publish(FlowLifecycleEvents.STAGE_PASSED, state, chooserBindingUuid, "METHOD_CHOOSER → password")
        state.currentBindingUuid = identification.bindingUuid
        store.save(state, props.slidingTtl)
        return pendingResp(state, identification)
    }

    /**
     * 完成 flow：加载 membership / tenant → 签发 token（形状照抄
     * IdentityLoginServiceImpl.performLogin §2）→ 会话置终态 → COMPLETED resp
     */
    private fun complete(state: FlowSessionState): FlowInstanceResp {
        val membershipInternalId = state.identifiedMembershipInternalId
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "流程缺少已识别的成员关系")
        val membership = membershipBaseService.getById(membershipInternalId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在: $membershipInternalId")
        val tenantInternalId = membership.internalTenantId ?: state.tenantInternalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "无法确定登录租户")
        val tenant = tenantService.getById(tenantInternalId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantInternalId")

        // ---- IdentityLoginServiceImpl.performLogin §2 原样 ----
        val loginClientId = "${tenant.code ?: "system"}-login-client"
        val internalMembershipId = membership.internalId
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val tokenResp = tokenService.generateToken(
            userId = internalMembershipId,
            username = membership.username ?: "",
            tenantCode = tenant.code,
            tenantId = tenant.internalId,
            tenantName = tenant.name,
            clientId = loginClientId,
            // identity_uuid 锚点：MembershipResp.identityId 即 identity 的 uuid，非内部雪花 Long
            extraClaims = buildMap {
                membership.identityId?.takeIf { it.isNotBlank() }?.let { put("identity_uuid", it) }
            }
        )

        state.currentBindingUuid = null
        store.save(state, props.slidingTtl)
        publish(
            FlowLifecycleEvents.FLOW_COMPLETED,
            state,
            null,
            "evidence=${state.passedEvidence.sorted().joinToString(FAILURE_NAME_SEPARATOR)}",
        )

        return FlowInstanceResp(
            flowToken = state.flowToken,
            state = FlowStateEnum.COMPLETED.name,
            flow = flowRef(state),
            passedEvidence = state.passedEvidence.toList(),
            tenant = FlowTenantRef(uuid = tenant.id.orEmpty(), code = tenant.code.orEmpty(), name = tenant.name.orEmpty()),
            result = FlowTokenResultResp(
                accessToken = tokenResp.accessToken,
                refreshToken = tokenResp.refreshToken ?: "",
                tokenType = tokenResp.tokenType,
                expiresIn = tokenResp.expiresIn,
                user = UserInfo(
                    userId = membership.id ?: "",
                    username = membership.username ?: "",
                    nickname = membership.displayName,
                    email = membership.email,
                    phone = membership.phone,
                    avatar = membership.avatarUrl,
                    tenantId = tenant.id,
                    tenantCode = tenant.code,
                    tenantName = tenant.name,
                    spaceId = membership.spaceId,
                ),
            ),
        )
    }

    // ---------- 内部：会话与响应装配 ----------

    /**
     * IDENTIFICATION 验密失败的跨会话防爆破（语义照抄
     * IdentityLoginServiceImpl.onLoginFailure：tracker 计数 → 登录尝试落库 →
     * 达阈值发布 AccountLockoutEvent）。租户 id 取会话固化上下文（识别失败时
     * 候选未定，无更精确租户可记）。
     */
    private fun onIdentificationFailure(state: FlowSessionState, identifier: String?, failureReason: String) {
        if (identifier.isNullOrBlank()) return
        val count = loginAttemptTracker.loginFailed(identifier)
        recordLoginAttempt(state, identifier, success = false, failureReason = failureReason)
        if (loginSecurityProperties.enableMaxAttempts && count >= loginSecurityProperties.maxAttempts) {
            runCatching {
                eventPublisher.publishEvent(
                    AccountLockoutEvent(
                        identifier = identifier,
                        tenantId = state.tenantInternalId,
                        clientIp = state.clientIp.ifEmpty { null },
                        userAgent = state.userAgent.ifEmpty { null },
                        failureCount = count,
                        failureReason = failureReason,
                    )
                )
            }.onFailure { logger.warn("发布账户锁定事件失败: {}", it.message) }
        }
    }

    /** 登录尝试落库（security_login_attempts，审计失败不影响主流程，同 IdentityLoginServiceImpl） */
    private fun recordLoginAttempt(
        state: FlowSessionState,
        identifier: String,
        success: Boolean,
        failureReason: String?,
    ) {
        runCatching {
            loginAttemptService.recordAttempt(
                RecordLoginAttemptReq(
                    tenantId = state.tenantInternalId,
                    username = identifier,
                    loginType = LoginTypeEnum.PASSWORD,
                    success = success,
                    failureReason = failureReason,
                    ipAddress = state.clientIp.ifEmpty { null },
                    userAgent = state.userAgent.ifEmpty { null },
                )
            )
        }.onFailure { logger.warn("记录登录尝试失败: {}", it.message) }
    }

    /** 读取活跃会话；不存在 → 过期口径；硬 TTL 已过 → 作废（FLOW_EXPIRED 事件）并拒绝 */
    private fun requireActive(token: String): FlowSessionState {
        val state = store.load(token)
            ?: throwError(ErrorCodeEnum.FLOW_SESSION_EXPIRED, "认证会话不存在或已过期")
        if (!state.hardExpiresAt.isAfter(Instant.now())) {
            store.delete(token)
            publish(FlowLifecycleEvents.FLOW_EXPIRED, state, state.currentBindingUuid, "hardExpiresAt exceeded")
            throwError(ErrorCodeEnum.FLOW_SESSION_EXPIRED, "认证会话已过期")
        }
        return state
    }

    private fun newState(req: FlowInstanceCreateReq, flow: AuthnFlowEntity, ctx: StartContext): FlowSessionState {
        return FlowSessionState(
            flowToken = newFlowToken(),
            flowInternalId = requireFlowInternalId(flow),
            flowSlug = flow.slug.orEmpty(),
            designation = flow.designation,
            tenantInternalId = ctx.tenantInternalId,
            tenantCode = ctx.tenantCode,
            tenantName = ctx.tenantName,
            spaceInternalId = ctx.spaceInternalId,
            appClientId = ctx.client?.clientId ?: req.clientId?.takeIf { it.isNotBlank() },
            appUuid = ctx.client?.uuid ?: req.appUuid?.takeIf { it.isNotBlank() },
            clientIp = currentClientIp().orEmpty(),
            userAgent = currentUserAgent().orEmpty(),
            currentBindingUuid = null,
            hardExpiresAt = Instant.now().plus(props.hardTtl),
            spaceUuid = ctx.spaceUuid,
            lockedTenantInternalId = ctx.lockedTenantInternalId,
        )
    }

    /**
     * 解析创建会话的客户端 / 租户锁定 / 空间上下文（1A）：
     * - `client_id` / `app_uuid` 查 [OidcClientDirectory] 并解析应用空间；
     * - 显式 `tenant_code` 校验有效租户并锁定 `lockedTenantInternalId`（非跨租户应用冲突时拒登）；
     * - 非跨租户应用锁定到归属租户；跨租户应用（如 `system-login-client`）保持未锁；
     * - 二者皆空时保留 `RequestContext` 兜底或无空间降级（`spaceInternalId=null`）。
     */
    private fun resolveStartContext(req: FlowInstanceCreateReq): StartContext {
        val client = req.clientId?.trim()?.takeIf { it.isNotEmpty() }?.let { oidcClientDirectory?.findByClientId(it) }
            ?: req.appUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { oidcClientDirectory?.findByUuid(it) }

        val explicitTenant = req.tenantCode?.trim()?.takeIf { it.isNotEmpty() }?.let { code ->
            val tenant = tenantService.getByCode(code)
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: %s", code)
            if (!isTenantActive(tenant)) {
                throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用: %s", code)
            }
            tenant
        }

        if (client != null && !client.isCrossTenant && client.tenantId != null && explicitTenant != null &&
            explicitTenant.internalId != client.tenantId
        ) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "应用不允许跨租户登录")
        }

        val clientSpace = client?.tenantId?.let { resolveSpace(it, client.defaultSpaceCode) }
        val contextTenantId = RequestContext.getTenantId()
        val contextSpaceId = RequestContext.getSpaceId()

        return when {
            explicitTenant != null -> {
                val space = if (client?.tenantId == explicitTenant.internalId) {
                    clientSpace ?: explicitTenant.internalId?.let { resolveSpace(it, null) }
                } else {
                    explicitTenant.internalId?.let { resolveSpace(it, null) } ?: clientSpace
                }
                StartContext(
                    client = client,
                    tenantInternalId = explicitTenant.internalId,
                    tenantCode = explicitTenant.code,
                    tenantName = explicitTenant.name,
                    lockedTenantInternalId = explicitTenant.internalId,
                    spaceInternalId = space?.id ?: contextSpaceId,
                    spaceUuid = space?.uuid,
                )
            }
            client != null && !client.isCrossTenant -> {
                val ownerTenant = client.tenantId?.let { tenantService.getById(it) }
                if (ownerTenant != null && !isTenantActive(ownerTenant)) {
                    throwError(ErrorCodeEnum.TENANT_DISABLED, "应用所属租户已被禁用")
                }
                val lockedId = ownerTenant?.internalId ?: client.tenantId
                StartContext(
                    client = client,
                    tenantInternalId = lockedId,
                    tenantCode = ownerTenant?.code,
                    tenantName = ownerTenant?.name,
                    lockedTenantInternalId = lockedId,
                    spaceInternalId = clientSpace?.id ?: contextSpaceId,
                    spaceUuid = clientSpace?.uuid,
                )
            }
            client != null && client.isCrossTenant -> StartContext(
                client = client,
                tenantInternalId = null,
                tenantCode = null,
                tenantName = null,
                lockedTenantInternalId = null,
                spaceInternalId = clientSpace?.id ?: contextSpaceId,
                spaceUuid = clientSpace?.uuid,
            )
            else -> {
                val contextTenant = contextTenantId?.let { tenantService.getById(it) }
                val contextSpace = contextSpaceId?.let { sid ->
                    runCatching { runWithoutTenantFilter { spaceRepository?.findSpaceById(sid) } }.getOrNull()
                }
                StartContext(
                    client = null,
                    tenantInternalId = contextTenant?.internalId,
                    tenantCode = contextTenant?.code,
                    tenantName = contextTenant?.name,
                    lockedTenantInternalId = null,
                    spaceInternalId = contextSpaceId,
                    spaceUuid = contextSpace?.uuid,
                )
            }
        }
    }

    /** 空间解析回退链：`preferredCode` → `"default"` → `"portal"` → 租户首个活跃空间 */
    private fun resolveSpace(tenantId: Long, preferredCode: String?): SpaceEntity? {
        val repo = spaceRepository ?: return null
        return runWithoutTenantFilter {
            val candidates = buildList {
                preferredCode?.trim()?.takeIf { it.isNotEmpty() }?.let { add(it) }
                add(DEFAULT_SPACE_CODE)
                add(PORTAL_SPACE_CODE)
            }.distinct()
            for (code in candidates) {
                val found = runCatching { repo.findSpaceByCode(tenantId, code) }.getOrNull()
                if (found != null && isSpaceUsable(found)) {
                    return@runWithoutTenantFilter found
                }
            }
            val activeSpaces = runCatching { repo.listSpacesByStatus(tenantId, SPACE_STATUS_ACTIVE) }
                .getOrDefault(emptyList())
            activeSpaces.firstOrNull { isSpaceUsable(it) }
                ?: runCatching { repo.listSpacesByTenant(tenantId) }
                    .getOrDefault(emptyList())
                    .firstOrNull { isSpaceUsable(it) }
        }
    }

    private fun isSpaceUsable(space: SpaceEntity): Boolean =
        space.deletedAt == null && !space.isSuspended && (space.status == null || space.status == 1)

    private fun isTenantActive(tenant: TenantResp): Boolean {
        if (tenant.status != 1) return false
        val expireTime = tenant.expireTime
        return expireTime == null || !expireTime.isBefore(LocalDateTime.now())
    }

    private fun computeSelfSignupEnabled(state: FlowSessionState): Boolean {
        val spaceId = state.spaceInternalId ?: return false
        val configService = systemConfigService ?: return false
        val globalEnabled = runAsSystem {
            configService.getBoolean(SELF_SIGNUP_CONFIG_KEY, false)
        }
        if (!globalEnabled) return false
        val featureService = spaceFeatureService ?: return false
        return runCatching {
            runWithoutTenantFilter { featureService.isFeatureEnabled(spaceId, Feature.SELF_REGISTRATION) }
        }.getOrDefault(false)
    }

    /** flow token：SecureRandom 256bit hex（spec §九 ≥128bit） */
    private fun newFlowToken(): String {
        val bytes = ByteArray(FLOW_TOKEN_BYTES)
        secureRandom.nextBytes(bytes)
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(Character.forDigit((b.toInt() shr 4) and 0xF, 16))
            sb.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return sb.toString()
    }

    private fun requireFlowInternalId(flow: AuthnFlowEntity): Long =
        flow.id ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "流程内部标识缺失")

    private fun pendingResp(
        state: FlowSessionState,
        view: BindingView,
        launchOverride: StageLaunchResp? = null,
    ): FlowInstanceResp = FlowInstanceResp(
        flowToken = state.flowToken,
        state = FlowStateEnum.PENDING.name,
        flow = flowRef(state),
        currentStage = stageDescriptor(state, view, launchOverride),
        passedEvidence = state.passedEvidence.toList(),
        tenant = state.tenantCode?.let {
            FlowTenantRef(uuid = "", code = it, name = state.tenantName.orEmpty())
        },
    )

    /**
     * 当前步骤描述符（页面按 stage_type 映射面板组件）
     *
     * 终审 I3 修复：IDENTIFICATION / METHOD_CHOOSER 的 `method_options` 不再硬编码，
     * 改由 [loginOptionsPort] 按会话空间作用域解析既有登录方式可用性（connector 可用
     * 列表 + passkey/qr 开关，spec §五），stage config 的 `methods` 数组可收窄；
     * 其余 payload 键维持现状。
     */
    private fun stageDescriptor(
        state: FlowSessionState,
        view: BindingView,
        launchOverride: StageLaunchResp?,
    ): StageDescriptor {
        val type = StageTypeEnum.valueOf(view.stage.stageType)
        val spaceUuid = state.spaceUuid
        val tenantLocked = state.lockedTenantInternalId != null
        val selfSignupEnabled = computeSelfSignupEnabled(state)
        val payload = when (type) {
            StageTypeEnum.IDENTIFICATION -> StagePayload(
                showTenantCode = !tenantLocked && state.tenantInternalId == null,
                methodOptions = methodOptions(state, view.stage),
                launch = launchOverride,
                spaceId = spaceUuid,
                selfSignupEnabled = selfSignupEnabled,
                tenantLocked = tenantLocked,
            )
            StageTypeEnum.MFA_VALIDATE -> StagePayload(
                factorTypes = listOf("BACKUP_CODE", "TOTP", "SMS", "EMAIL"),
                spaceId = spaceUuid,
                tenantLocked = tenantLocked,
            )
            StageTypeEnum.TENANT_SELECTION -> StagePayload(
                tenants = state.tenantCandidates.map {
                    FlowTenantRef(uuid = "", code = it.code, name = it.name)
                },
                spaceId = spaceUuid,
                tenantLocked = tenantLocked,
            )
            StageTypeEnum.METHOD_CHOOSER -> StagePayload(
                methodOptions = methodOptions(state, view.stage),
                launch = launchOverride,
                spaceId = spaceUuid,
                selfSignupEnabled = selfSignupEnabled,
                tenantLocked = tenantLocked,
            )
        }
        return StageDescriptor(
            bindingUuid = view.bindingUuid,
            stageType = view.stage.stageType,
            title = view.stage.name ?: type.name,
            payload = payload,
        )
    }

    /**
     * 登录方式选项装配（终审 I3）：
     * 1. 端口解析可用性 → PASSWORD（恒有，账密表单本体）+ PASSKEY/QR（按开关）+
     *    SOCIAL（逐已启用 connector，带 connector_type——页面按 type 分发渲染）；
     * 2. stage config `methods` 数组收窄（缺省 = 全部可用项；config 损坏按缺省 +
     *    warn，不 fail 登录——管理面配置错误不得阻断认证）。
     */
    private fun methodOptions(state: FlowSessionState, stage: AuthnStageEntity): List<MethodOptionResp> {
        val availability = loginOptionsPort.resolve(state.spaceInternalId)
        val options = buildList {
            add(MethodOptionResp(type = OPTION_PASSWORD, label = "密码登录"))
            if (availability.passkeyEnabled) add(MethodOptionResp(type = OPTION_PASSKEY, label = "通行密钥"))
            if (availability.qrEnabled) add(MethodOptionResp(type = OPTION_QR, label = "扫码登录"))
            availability.connectorTypes.forEach { connectorType ->
                add(MethodOptionResp(type = OPTION_SOCIAL, label = connectorType, connectorType = connectorType))
            }
        }
        val allowed = parseAllowedMethods(stage.config)
        return if (allowed == null) options else options.filter { it.type in allowed }
    }

    /**
     * stage config 的 `methods` 数组解析；null = 按全部可用项下发。
     * config 非法（JSON 损坏 / methods 不是字符串数组）→ warn + null（缺省语义）。
     */
    private fun parseAllowedMethods(config: String?): Set<String>? {
        val raw = config?.takeIf { it.isNotBlank() } ?: return null
        val map = try {
            @Suppress("UNCHECKED_CAST")
            objectMapper.readValue(raw, Map::class.java) as Map<String, Any?>
        } catch (ex: Exception) {
            logger.warn("stage config JSON 解析失败，method_options 按类型默认配置下发: {}", ex.message)
            return null
        }
        val methods = (map[CONFIG_METHODS_KEY] as? List<*>)
            ?.mapNotNull { entry -> (entry as? String)?.uppercase() }
            ?.toSet()
        if (methods == null) {
            logger.warn("stage config.methods 不是字符串数组，method_options 按类型默认配置下发")
        }
        return methods?.takeIf { it.isNotEmpty() }
    }

    private fun flowRef(state: FlowSessionState) = FlowRefResp(
        slug = state.flowSlug,
        // 会话未固化 flow 显示名，回落 slug（页面主显示 slug 足够定位）
        name = state.flowSlug,
        designation = state.designation,
    )

    /** 终止 flow（DENIED 无会话可恢复：删除并返回拒绝原因） */
    private fun denied(state: FlowSessionState, reason: String, publishEvent: Boolean): FlowInstanceResp {
        if (publishEvent) {
            publish(FlowLifecycleEvents.DENIED, state, state.currentBindingUuid, reason)
        }
        store.delete(state.flowToken)
        return FlowInstanceResp(
            flowToken = "",
            state = FlowStateEnum.DENIED.name,
            flow = flowRef(state),
            denialReason = reason,
        )
    }

    private fun publish(kind: String, state: FlowSessionState, bindingUuid: String?, detail: String?) {
        val event = FlowLifecycleEvent(kind, state.flowSlug, state.tenantCode, bindingUuid, detail)
        // 监听器接入不在本期：事件先落日志（spec §九审计事件）
        logger.info("FlowLifecycleEvent {} flow={} tenant={} binding={} detail={}", kind, event.flowSlug, event.tenantCode, bindingUuid, detail)
        eventPublisher.publishEvent(event)
    }

    private fun currentClientIp(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.remoteAddr

    private fun currentUserAgent(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.getHeader("User-Agent")

    companion object {
        /** flow token 字节数（256 bit → 64 hex 字符） */
        private const val FLOW_TOKEN_BYTES = 32

        private const val FAILURE_NAME_SEPARATOR = ", "

        /**
         * 回填守卫覆盖的证据集（终审 I1）：任一主因子链路证据在会话即拒绝回填——
         * PRIMARY_FACTOR_PASSED（已回填）、PASSWORD_PASSED（账密已识别）、
         * MFA_PASSED（补验已通过）、TENANT_SELECTED（候选已选定）
         */
        private val PRIMARY_FACTOR_EVIDENCES = setOf(
            AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name,
            AuthnEvidenceEnum.PASSWORD_PASSED.name,
            AuthnEvidenceEnum.MFA_PASSED.name,
            AuthnEvidenceEnum.TENANT_SELECTED.name,
        )

        /** method_options 选项类型（MethodOptionResp.type 词表，spec §五） */
        private const val OPTION_PASSWORD = "PASSWORD"
        private const val OPTION_PASSKEY = "PASSKEY"
        private const val OPTION_QR = "QR"
        private const val OPTION_SOCIAL = "SOCIAL"

        /** stage config 收窄键（终审 I3） */
        private const val CONFIG_METHODS_KEY = "methods"

        private const val SELF_SIGNUP_CONFIG_KEY = "login.allow_self_signup"
        private const val DEFAULT_SPACE_CODE = "default"
        private const val PORTAL_SPACE_CODE = "portal"
        private const val SPACE_STATUS_ACTIVE = "ACTIVE"
    }
}
