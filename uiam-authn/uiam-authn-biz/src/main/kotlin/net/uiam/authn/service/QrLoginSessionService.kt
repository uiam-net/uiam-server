package net.uiam.authn.service

import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.stereotype.Service
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.req.QrLoginSessionCreateReq
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.domain.resp.QrLoginSessionResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.service.blocksLegacyLoginToken
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * 扫码确认登录会话服务（task-3，spec §6）
 *
 * Web 端创建 QR 会话并展示二维码 → 已登录的移动端扫普通二维码后调用
 * confirm/deny → Web 轮询在 CONFIRMED 时**一次性**领取登录 token（领取后会话转 CONSUMED）。
 *
 * Redis Key: authn:qr:session:{qrToken} = QrLoginSessionState 的 Jackson JSON（字段演进安全）
 * TTL: 120s（PENDING）；confirm 写 CONFIRMED 时收缩到 30s（压缩窃听者抢 poll 的窗口）
 *
 * 安全设计：
 * - qrToken：SecureRandom 32 字节 hex（64 字符），不透明、不可枚举，即持有即凭证；
 * - create/poll 公开但按 IP 限流（authn:qr:rl:{ip}:{action}；IP 由可信代理感知的
 *   QrClientIpResolver 解析，限流与审计同源）；
 * - confirm/deny 需有效**人类** JWT：principal_type=machine/client 拒绝；缺失（历史 token）
 *   按"有 user_id 即人类"回退——机器 token 含 membership_id(SA) 但不含 user_id（M2M spec）；
 * - 租户一致：创建时绑定 tenantCode 则扫描端 token 租户必须一致，未绑定则采纳扫描端租户；
 *   强不变量：扫描端 membership 必须属于目标租户（任一侧缺失即 fail-closed）；
 * - identity uuid fail-closed：解析不到身份 uuid 不签发（uuid-only 契约的不变量）；
 * - 状态迁移原子：poll 领取与 confirm/deny 均先原子 delete 占位，仅占位成功者可迁移，
 *   输家得到"已被处理"语义，不产生重复成功审计；
 * - token 一次性领取：poll 读到 CONFIRMED 后先原子 delete 占位，删除成功者才有签发权，
 *   并发轮询只有一个能拿到 token，交付后写回 CONSUMED 标记供再次轮询观察状态。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Service
class QrLoginSessionService(
    private val redisTemplate: RedisTemplate<String, String>,
    private val tokenService: ITokenService,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val identityRepository: IdentityRepository,
    private val loginAttemptService: ILoginAttemptService,
    @Value("\${uiam.authn.qr.confirm-origin:}") private val confirmOrigin: String = "",
    // task-14（可选装配，同 eventPublisher 先例）：主因子回填服务，实现 FlowBackfillService 在 authn-biz
    private val flowBackfill: IFlowBackfillService? = null,
    @Value("\${uiam.portal.base-url:http://localhost:3003}") private val portalBaseUrl: String = "http://localhost:3003",
) {

    private val logger = LoggerFactory.getLogger(QrLoginSessionService::class.java)

    private val objectMapper = JsonMapper.builder()
        .findAndAddModules()
        .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
        .build()

    private val secureRandom = SecureRandom()

    companion object {
        private const val KEY_PREFIX = "authn:qr:session:"
        private const val RATE_LIMIT_KEY_PREFIX = "authn:qr:rl:"
        private const val QR_CONFIRM_PATH = "/qr-confirm#t="

        /** 会话有效期 120s（PENDING） */
        private val SESSION_TTL: Duration = Duration.ofSeconds(120)

        /** CONFIRMED 会话写回时收缩到的 TTL（秒）：压缩窃听者抢 poll 领取的窗口 */
        private const val CONFIRMED_TTL_SECONDS = 30L

        /** create：单 IP 每分钟上限（生成二维码是低频动作） */
        private const val CREATE_LIMIT_PER_MINUTE = 10L

        /** poll：单 IP 每分钟上限（前端 2-3s 轮询一次约 20-30/min，上限放宽到 120） */
        private const val POLL_LIMIT_PER_MINUTE = 120L

        /** 人/机器判别（M2M_TOKEN_CLAIMS_SPEC）：principal_type 为 machine/client 均非人类 */
        private val MACHINE_PRINCIPAL_TYPES = setOf("machine", "client")

        const val STATUS_PENDING = "PENDING"
        const val STATUS_CONFIRMED = "CONFIRMED"
        const val STATUS_CONSUMED = "CONSUMED"
        const val STATUS_DENIED = "DENIED"
    }

    // ================================ create ================================

    /**
     * 创建 QR 登录会话（公开，IP 限流）
     *
     * @param req 可选绑定租户代码与应用名
     * @param clientIp 限流锚点（可信代理感知解析结果）
     */
    fun create(req: QrLoginSessionCreateReq, clientIp: String): QrLoginSessionResp {
        checkRateLimit(clientIp, "create", CREATE_LIMIT_PER_MINUTE)

        // 绑定租户时先验证存在且启用（对齐 TenantSwitchService 的目标租户校验口径），
        // 避免发出注定无法确认的死二维码
        val tenantCode = req.tenantCode?.trim()?.takeIf { it.isNotEmpty() }
        val boundTenant: TenantEntity? = tenantCode?.let { code ->
            val tenant = tenantRepository.findTenantByCode(code)
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: %s", code)
            throwError(tenant.status != 1, ErrorCodeEnum.OPERATION_NOT_ALLOWED, "目标企业已停用")
            tenant
        }

        val qrToken = generateQrToken()
        val state = QrLoginSessionState(
            status = STATUS_PENDING,
            tenantCode = boundTenant?.code,
            tenantId = boundTenant?.id,
            tenantName = boundTenant?.name,
            appName = req.appName?.trim()?.takeIf { it.isNotEmpty() },
            // task-14：flow_token 在创建时写入 QR 会话存储（spec §6.3 QR 特例）
            flowToken = req.flowToken?.trim()?.takeIf { it.isNotEmpty() },
            createdAtEpochMs = System.currentTimeMillis(),
        )
        redisTemplate.opsForValue().set(KEY_PREFIX + qrToken, objectMapper.writeValueAsString(state), SESSION_TTL)
        logger.debug("QR login session created: tenant={}, appName={}", boundTenant?.code, state.appName)

        return QrLoginSessionResp(
            qrToken = qrToken,
            qrContent = buildQrContent(qrToken),
            expiresIn = SESSION_TTL.seconds,
            status = STATUS_PENDING,
        )
    }

    // ================================ poll ================================

    /**
     * 轮询会话状态（公开，IP 限流）。
     *
     * PENDING/DENIED/CONSUMED 只回状态不回 token；CONFIRMED 一次性领取：
     * 签发 token 后立即转 CONSUMED，再次轮询不再返回 token。
     */
    fun poll(qrToken: String, clientIp: String): QrLoginSessionResp {
        checkRateLimit(clientIp, "poll", POLL_LIMIT_PER_MINUTE)

        val key = KEY_PREFIX + qrToken
        val state = readState(key) ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")

        return when (state.status) {
            STATUS_PENDING -> pollResp(qrToken, state, remainingTtl(key), token = null)
            STATUS_DENIED -> pollResp(qrToken, state, remainingTtl(key), token = null)
            STATUS_CONSUMED -> pollResp(qrToken, state, remainingTtl(key), token = null)
            // task-14：CONFIRMED 一次性领取照旧；创建时带 flow_token 的会话在此挂回填 continuation。
            // H1/M1（修复轮 1）：continuation 为 PENDING（需补 MFA）/ DENIED（策略拒绝）→
            // 不交付登录 token（服务端硬强制；拦截不消费会话，重复轮询幂等可见 continuation，
            // 最终 token 由 flow 补验完成后的 COMPLETED 响应发放）。COMPLETED/无 flow 照常领取。
            STATUS_CONFIRMED -> {
                val flowResp = state.flowResp
                if (flowResp?.blocksLegacyLoginToken() == true) {
                    pollResp(qrToken, state, remainingTtl(key), token = null).copy(flow = flowResp)
                } else {
                    handOffToken(qrToken, key, state).copy(flow = flowResp)
                }
            }
            else -> throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")
        }
    }

    /** CONFIRMED 会话的一次性 token 领取（以会话身份调 T1 管道签发） */
    private fun handOffToken(qrToken: String, key: String, state: QrLoginSessionState): QrLoginSessionResp {
        // 一次性领取：先原子 delete 占位，删除成功者才有签发权（并发轮询只有一个能拿到）
        val remaining = remainingTtl(key)
        if (redisTemplate.delete(key) != true) {
            return pollResp(qrToken, state.copy(status = STATUS_CONSUMED), remaining, token = null)
        }

        val membershipId = state.membershipId
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话数据不完整")
        val tenantCode = state.tenantCode
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话数据不完整")
        val username = state.username ?: "user-$membershipId"
        // identity_uuid 是 uuid-only 契约的身份锚点（confirm 已 fail-closed 保证），缺失即拒发
        val identityUuid = state.identityUuid?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话数据不完整")

        try {
            val token = tokenService.generateToken(
                userId = membershipId,
                username = username,
                tenantCode = tenantCode,
                tenantId = state.tenantId,
                tenantName = state.tenantName,
                clientId = "$tenantCode-login-client",
                scopes = null,
                extraClaims = mapOf("identity_uuid" to identityUuid),
            )
            // 写回 CONSUMED 标记：再次轮询可见终态且拿不到 token
            writeState(key, state.copy(status = STATUS_CONSUMED), remainingSeconds = remaining)
            logger.info("QR login token handed off: tenant={}, membershipId={}", tenantCode, membershipId)
            return pollResp(qrToken, state.copy(status = STATUS_CONFIRMED), remaining, token = token)
        } catch (e: Exception) {
            // 占位已删除：签发失败即会话终止（fail-closed），Web 端需重新生成二维码
            logger.error("QR login token handoff failed: qrToken={}, membershipId={}", qrToken, membershipId, e)
            throw e
        }
    }

    // ================================ confirm / deny ================================

    /**
     * 扫码确认（移动端，需任意有效人类 JWT）。
     *
     * 校验链：人类主体 → 租户一致（绑定则必须相等，未绑定则采纳扫描端租户）→
     * 目标租户存在且启用 → 扫描端成员关系活跃且属于目标租户（强不变量，fail-closed）→
     * identity uuid 可解析（fail-closed）→ 原子占位（仅 PENDING→CONFIRMED 迁移赢家生效）。
     * 校验失败不消耗会话；占位输家得到"已被处理"语义且不重复审计成功。
     */
    fun confirm(qrToken: String, scannerJwt: Jwt, clientIp: String, userAgent: String?): QrLoginSessionResp {
        val key = KEY_PREFIX + qrToken
        val state = readState(key) ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")
        if (state.status != STATUS_PENDING) {
            recordAudit(state, username = scannerJwt.subject, success = false,
                failureReason = "二维码已确认或已失效", clientIp = clientIp, userAgent = userAgent)
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "二维码已确认或已失效")
        }

        val scanner = resolveScanner(scannerJwt)

        // 租户一致性：创建时绑定 tenantCode 则扫描端必须同租户；未绑定则写入扫描端租户
        val tenantCode = if (state.tenantCode != null) {
            throwError(
                state.tenantCode != scanner.tenantCode,
                ErrorCodeEnum.TENANT_MISMATCH, "扫码账号与企业二维码不匹配"
            )
            state.tenantCode
        } else {
            scanner.tenantCode
                ?: throwError(ErrorCodeEnum.TENANT_MISMATCH, "扫码 token 缺少租户信息")
        }

        // 目标租户（会话签发 token 所用租户）存在且启用
        val tenant = tenantRepository.findTenantByCode(tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: %s", tenantCode)
        throwError(tenant.status != 1, ErrorCodeEnum.OPERATION_NOT_ALLOWED, "目标企业已停用")

        // 扫描端成员关系仍活跃
        val membership = membershipRepository.findMembershipById(scanner.membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在: %d", scanner.membershipId)
        throwError(
            membership.status != MembershipEntity.STATUS_ACTIVE,
            ErrorCodeEnum.OPERATION_NOT_ALLOWED, "成员关系已失效"
        )
        // 强不变量（fail-closed）：membership 必须属于目标租户；任一侧缺失即拒，
        // 防止跨租户 membership 借道同 code 租户别名签发
        throwError(
            membership.tenantId == null || membership.tenantId != tenant.id,
            ErrorCodeEnum.TENANT_MISMATCH, "成员关系与目标企业不匹配"
        )

        // identity uuid 锚点（uuid-only）：Entity 路径 identityId(Long) → IdentityEntity.uuid，
        // 与 MembershipResp.identityId 装配口径一致。解析不到即 fail-closed，宁拒不发
        val identityUuid = membership.identityId
            ?.let { identityRepository.findIdentityById(it)?.uuid }
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "成员关系对应身份不存在或缺少 uuid")

        // task-14（spec §6.3 QR 特例）：创建时携带 flow_token 的会话，confirm 通过后由
        // 服务端反查 flow 会话回填主因子证据（手机确认端点不加参数）。宽松口径：
        // flow 会话过期 → null → 无 flow 继续（不炸掉已成功的扫码确认）；
        // FLOW_STAGE_INVALID 等传播 → confirm 失败且会话未被消费（可重扫）。
        // continuation 的 result 剥离——登录 token 仍由 poll 一次性下发。
        val flowResp = state.flowToken?.takeIf { it.isNotBlank() }?.let { flowToken ->
            flowBackfill?.recordPrimaryFactorLenient(flowToken, scanner.membershipId, scanner.membershipId)
                ?.copy(result = null)
        }

        // 原子占位：仅 PENDING→CONFIRMED 迁移赢家继续；输家得到"已被处理"且不重复审计成功
        val remaining = remainingTtl(key)
        if (redisTemplate.delete(key) != true) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "二维码已确认或已失效")
        }

        writeState(
            key,
            state.copy(
                status = STATUS_CONFIRMED,
                tenantCode = tenantCode,
                tenantId = tenant.id,
                tenantName = tenant.name,
                username = membership.username ?: scannerJwt.subject,
                membershipId = scanner.membershipId,
                identityUuid = identityUuid,
                flowResp = flowResp,
            ),
            // CONFIRMED 写回收缩 TTL 到 30s（不超过剩余 TTL），压缩窃听者抢 poll 的窗口
            remainingSeconds = remaining.takeIf { it > 0 }?.coerceAtMost(CONFIRMED_TTL_SECONDS)
                ?: CONFIRMED_TTL_SECONDS,
        )
        recordAudit(state.copy(tenantId = tenant.id), username = membership.username ?: scannerJwt.subject,
            success = true, failureReason = null, clientIp = clientIp, userAgent = userAgent)
        logger.info(
            "QR login confirmed: tenant={}, membershipId={}, identityUuid={}",
            tenantCode, scanner.membershipId, identityUuid
        )

        return QrLoginSessionResp(
            qrToken = qrToken,
            qrContent = buildQrContent(qrToken),
            expiresIn = remainingTtl(key).coerceAtLeast(0),
            status = STATUS_CONFIRMED,
        )
    }

    /**
     * 扫码拒绝（移动端，需任意有效人类 JWT）。仅 PENDING 会话可拒绝；
     * 与 confirm 同法原子占位，输家得到"已被处理"语义。
     */
    fun deny(qrToken: String, scannerJwt: Jwt, clientIp: String, userAgent: String?): QrLoginSessionResp {
        val key = KEY_PREFIX + qrToken
        val state = readState(key) ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")
        throwError(state.status != STATUS_PENDING, ErrorCodeEnum.OPERATION_NOT_ALLOWED, "二维码已确认或已失效")

        val scanner = resolveScanner(scannerJwt)
        if (state.tenantCode != null) {
            throwError(
                state.tenantCode != scanner.tenantCode,
                ErrorCodeEnum.TENANT_MISMATCH, "扫码账号与企业二维码不匹配"
            )
        }

        // 原子占位：仅 PENDING→DENIED 迁移赢家继续
        val remaining = remainingTtl(key)
        if (redisTemplate.delete(key) != true) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "二维码已确认或已失效")
        }

        writeState(
            key,
            state.copy(status = STATUS_DENIED, tenantCode = state.tenantCode ?: scanner.tenantCode),
            remainingSeconds = remaining,
        )
        recordAudit(state, username = scannerJwt.subject, success = false,
            failureReason = "用户拒绝扫码登录", clientIp = clientIp, userAgent = userAgent)
        logger.info("QR login denied by scanner: qrToken={}", qrToken)

        return QrLoginSessionResp(
            qrToken = qrToken,
            qrContent = buildQrContent(qrToken),
            expiresIn = remaining.coerceAtLeast(0),
            status = STATUS_DENIED,
        )
    }

    // ================================ 扫描端主体解析 ================================

    private data class ScannerContext(
        val membershipId: Long,
        val tenantId: Long?,
        val tenantCode: String?,
    )

    /**
     * 从扫描端 JWT（JwtAuthenticationFilter 产物 JwtAuthenticationToken 的 token）解析主体。
     *
     * 人/机器判别（M2M_TOKEN_CLAIMS_SPEC）：principal_type=machine/client 一票拒绝；
     * claim 缺失（历史 token）按"有 user_id 即人类"回退——机器 token 含 membership_id(SA)
     * 但**不含** user_id，因此 user_id 缺失即非人类（仅 membership_id 不足以证明人类）。
     * membership_id 仅在确认人类后作为取值来源（缺失时 user_id 与其同值兜底）。
     */
    private fun resolveScanner(jwt: Jwt): ScannerContext {
        val principalType = jwt.claims["principal_type"]?.toString()
        throwError(
            principalType != null && principalType in MACHINE_PRINCIPAL_TYPES,
            ErrorCodeEnum.AUTHENTICATION_FAILED, "机器主体不能确认扫码登录"
        )

        val userId = jwt.claims["user_id"]?.toString()?.toLongOrNull()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "token 缺少人类身份声明")

        return ScannerContext(
            membershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull() ?: userId,
            tenantId = jwt.claims["tenant_id"]?.toString()?.toLongOrNull(),
            tenantCode = jwt.claims["tenant_code"]?.toString(),
        )
    }

    // ================================ 内部工具 ================================

    /** IP 限流（仿 RedisLoginAttemptTracker：窗口计数，超阈值业务异常） */
    private fun checkRateLimit(clientIp: String, action: String, limitPerMinute: Long) {
        val key = "$RATE_LIMIT_KEY_PREFIX$clientIp:$action"
        val count = redisTemplate.opsForValue().increment(key) ?: 1L
        if (count == 1L) {
            redisTemplate.expire(key, Duration.ofMinutes(1))
        }
        if (count > limitPerMinute) {
            throwError(ErrorCodeEnum.RATE_LIMIT_EXCEEDED, "请求过于频繁，请稍后再试")
        }
    }

    /** qrToken：SecureRandom 32 字节 hex（64 字符，不透明、不可枚举） */
    private fun generateQrToken(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /** 二维码内容：{origin}/qr-confirm#t={qrToken}；confirm-origin 为空时回退 uiam.portal.base-url */
    private fun buildQrContent(qrToken: String): String {
        val origin = confirmOrigin.trim().trimEnd('/')
            .ifBlank { portalBaseUrl.trim().trimEnd('/') }
        return "$origin$QR_CONFIRM_PATH$qrToken"
    }

    private fun readState(key: String): QrLoginSessionState? {
        val raw = redisTemplate.opsForValue().get(key) ?: return null
        return try {
            objectMapper.readValue(raw, QrLoginSessionState::class.java)
        } catch (e: Exception) {
            logger.warn("QR session value corrupted: {}", e.message)
            throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")
        }
    }

    /**
     * 写回会话状态，TTL 一律取显式传入的剩余秒数（fail-closed：<=0 拒绝写，
     * 不用全量 TTL 兜底复活会话）。
     */
    private fun writeState(key: String, state: QrLoginSessionState, remainingSeconds: Long) {
        val ttl = remainingSeconds.takeIf { it > 0 }
            ?.let { Duration.ofSeconds(it) }
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED, "QR 会话不存在或已过期")
        redisTemplate.opsForValue().set(key, objectMapper.writeValueAsString(state), ttl)
    }

    private fun remainingTtl(key: String): Long {
        val seconds = redisTemplate.getExpire(key, TimeUnit.SECONDS)
        return if (seconds == null || seconds < 0) -1L else seconds
    }

    private fun pollResp(qrToken: String, state: QrLoginSessionState, remaining: Long, token: AuthTokenResp?) =
        QrLoginSessionResp(
            qrToken = qrToken,
            qrContent = buildQrContent(qrToken),
            expiresIn = remaining.coerceAtLeast(0),
            status = state.status,
            token = token,
            appName = state.appName,
        )

    /** 登录审计（沿用既有 ILoginAttemptService 入口；审计失败不影响主流程） */
    private fun recordAudit(
        state: QrLoginSessionState,
        username: String?,
        success: Boolean,
        failureReason: String?,
        clientIp: String,
        userAgent: String?,
    ) {
        try {
            loginAttemptService.recordAttempt(
                RecordLoginAttemptReq(
                    tenantId = state.tenantId,
                    username = username ?: "unknown",
                    loginType = LoginTypeEnum.QR_CONFIRM,
                    success = success,
                    failureReason = failureReason,
                    ipAddress = clientIp,
                    userAgent = userAgent,
                )
            )
        } catch (e: Exception) {
            logger.warn("QR login audit recording failed: {}", e.message)
        }
    }
}

/**
 * QR 会话 Redis 值（Jackson JSON，字段演进安全）。
 *
 * PENDING：仅 status/tenantCode（可空绑定）/tenantId/tenantName/appName/createdAtEpochMs
 * （task-14：创建时携带 flow_token 的会话另存 flowToken）；
 * CONFIRMED 起：membershipId/identityUuid/username 填充（token 签发数据）；
 * task-14：confirm 服务端反查回填成功时 flowResp 存回填 continuation（result 剥离），
 * 供 poll 响应 flow 字段带出；
 * CONSUMED/DENIED：同 CONFIRMED 字段保留，供再次轮询观察终态。
 */
data class QrLoginSessionState(
    val status: String,
    val tenantCode: String? = null,
    val tenantId: Long? = null,
    val tenantName: String? = null,
    val username: String? = null,
    val membershipId: Long? = null,
    val identityUuid: String? = null,
    val appName: String? = null,
    /** task-14：创建时携带的 flow 会话令牌（无 flow 时为 null） */
    val flowToken: String? = null,
    /** task-14：confirm 回填的 flow continuation（result 已剥离；未回填/无 flow 时为 null） */
    val flowResp: FlowInstanceResp? = null,
    val createdAtEpochMs: Long? = null,
)
