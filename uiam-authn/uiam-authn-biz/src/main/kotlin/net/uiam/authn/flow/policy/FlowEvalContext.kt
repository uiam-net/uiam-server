package net.uiam.authn.flow.policy

/**
 * SpEL 条件可引用的"用户"侧数据（主因子识别后由引擎注入；之前为 null）
 *
 * @param mfaEnabled 用户是否开启 MFA
 * @param username 登录名
 * @param source 用户来源（如 in-house / social provider），可空
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowUserEval(
    val mfaEnabled: Boolean,
    val username: String,
    val source: String? = null,
)

/**
 * SpEL 条件可引用的"应用"侧数据（识别到的 client app；匿名入口为 null）
 *
 * @param clientId 应用外部自然键（OAuth2 client_id）
 * @param uuid 应用 uuid
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowAppEval(
    val clientId: String?,
    val uuid: String?,
)

/**
 * SpEL 条件可引用的"当前 flow"运行时数据
 *
 * @param tenantCandidates 当前可选择的租户候选数（0=尚未识别）
 * @param evidence 会话内已收集证据集合（[net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum] 名）
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowFlowEval(
    val tenantCandidates: Int,
    val evidence: Set<String>,
)

/**
 * 租户轻量视图（biz 侧求值上下文专用，与 wire 层 XxxRef 无关）
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowTenantRefView(
    val uuid: String,
    val code: String? = null,
    val name: String? = null,
)

/**
 * 空间轻量视图（biz 侧求值上下文专用，与 wire 层 XxxRef 无关）
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowSpaceRefView(
    val uuid: String,
    val name: String? = null,
)

/**
 * 策略求值上下文——作为 SpEL 表达式的 root object（spec §七）
 *
 * 字段即表达式根路径：`user.mfaEnabled`、`tenant.code`、`app.clientId`、
 * `clientIp`、`flow.evidence` 等。不可识别段为 null（如主因子识别前的 [user]），
 * 表达式对其取值会求值失败 → 按 fail-closed 处理（见 [FlowPolicyEvaluator]）。
 *
 * @param user 主因子识别后的用户数据；识别前为 null
 * @param tenant 已确定租户；未确定时为 null
 * @param space 已确定空间；未确定/租户全局时为 null
 * @param app 识别到的应用；匿名入口为 null
 * @param clientIp 客户端 IP
 * @param userAgent 客户端 UA
 * @param flow 当前 flow 运行时数据
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowEvalContext(
    val user: FlowUserEval?,
    val tenant: FlowTenantRefView?,
    val space: FlowSpaceRefView?,
    val app: FlowAppEval?,
    val clientIp: String,
    val userAgent: String,
    val flow: FlowFlowEval,
)
