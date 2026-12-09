package net.uiam.authn

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.atLeastOnce
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.req.QrLoginSessionCreateReq
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.QrLoginSessionService
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * 扫码确认登录会话（task-3，spec §6；review R1 安全加固）。
 *
 * 断言边界说明：本模块既有登录测试均为纯 Mockito 单测（无 Spring 上下文/真实 Redis），
 * 因此 RedisTemplate 以内存 map 模拟（set/get/delete/increment/expire/TTL 语义齐全）。
 *
 * 覆盖（brief Step 1 断言清单 + R1 修复）：
 * - create 生成 128-bit 随机 qrToken（≥32 字符、不可枚举）且 TTL 120s；
 * - qrContent 默认 `{portalBaseUrl}/qr-confirm#t={qrToken}`（confirm-origin 可配覆盖）；
 * - poll PENDING 不泄露 identity（token==null）；
 * - confirm 后 poll 一次性返回 token 且状态转 CONSUMED（CONFIRMED 写回收缩 TTL 到 30s）；
 * - deny 后 CONFIRMED 不可达（confirm 抛业务异常）；
 * - tenant 不一致 confirm 抛业务异常；
 * - 人类判别（M2M spec）：principal_type=machine/client 拒绝；历史 token 无 principal_type
 *   时按"有 user_id 即人类"——仅 membership_id（机器 token 形态）拒绝；
 * - identity uuid 缺失 fail-closed；
 * - membership↔目标租户强不变量 fail-closed（含 tenantId=null）；
 * - confirm/deny 原子占位：输家"已被处理"，不重复成功审计；
 * - confirm 落 QR_CONFIRM 登录审计。
 */
class QrLoginSessionServiceTest {

    private val identityUuid = "0198c0de-0000-7000-8000-000000000600"
    private val clientIp = "203.0.113.7"

    // ---------- 内存 Redis ----------
    private class Entry(val value: String, val expiresAtMs: Long)

    private val store = ConcurrentHashMap<String, Entry>()
    private val counters = ConcurrentHashMap<String, Long>()

    private val valueOps: ValueOperations<String, String> =
        mock(ValueOperations::class.java) as ValueOperations<String, String>
    private val redisTemplate: RedisTemplate<String, String> =
        mock(RedisTemplate::class.java) as RedisTemplate<String, String>

    // ---------- 协作对象 ----------
    private val tokenService: ITokenService = mock(ITokenService::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val identityRepository: IdentityRepository = mock(IdentityRepository::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val flowBackfill: net.uiam.authn.service.IFlowBackfillService =
        mock(net.uiam.authn.service.IFlowBackfillService::class.java)

    private val service = QrLoginSessionService(
        redisTemplate = redisTemplate,
        tokenService = tokenService,
        membershipRepository = membershipRepository,
        tenantRepository = tenantRepository,
        identityRepository = identityRepository,
        loginAttemptService = loginAttemptService,
        confirmOrigin = "",
        flowBackfill = flowBackfill,
        portalBaseUrl = "https://auth.uiam.net",
    )

    @BeforeEach
    fun setUp() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)

        `when`(valueOps.set(any(), any(), any<Duration>())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val value = inv.getArgument<String>(1)
            val ttl = inv.getArgument<Duration>(2)
            store[key] = Entry(value, System.currentTimeMillis() + ttl.toMillis())
            null
        }
        `when`(valueOps.get(any())).thenAnswer { inv ->
            val entry = store[inv.getArgument<String>(0)]
            if (entry == null || entry.expiresAtMs <= System.currentTimeMillis()) null else entry.value
        }
        `when`(valueOps.increment(any())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.delete(any(String::class.java))).thenAnswer { inv ->
            store.remove(inv.getArgument<String>(0)) != null
        }
        `when`(redisTemplate.expire(any(), any<Duration>())).thenReturn(true)
        `when`(redisTemplate.getExpire(any(), any<TimeUnit>())).thenAnswer { inv ->
            val entry = store[inv.getArgument<String>(0)] ?: return@thenAnswer -2L
            ((entry.expiresAtMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
        }

        // Web 端目标租户（crm-40101）全局可用
        `when`(tenantRepository.findTenantByCode("crm-40101")).thenReturn(
            TenantEntity().apply {
                id = 10L
                code = "crm-40101"
                name = "Tenant crm-40101"
                status = 1
            }
        )

        stubGenerateToken()
    }

    // ---------- create ----------

    @Test
    fun `create generates unguessable qrToken with 120s TTL and default qrContent`() {
        val resp = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101", appName = "acme"), clientIp)

        assertTrue(resp.qrToken.isNotBlank(), "qrToken 必须 非 blank")
        assertTrue(resp.qrToken.length >= 32, "qrToken 长度必须 ≥32（不可枚举）")
        assertEquals(
            "https://auth.uiam.net/qr-confirm#t=${resp.qrToken}",
            resp.qrContent,
            "confirmOrigin 为空时 qrContent 必须回退 portalBaseUrl 并拼接 /qr-confirm#t=，实际: ${resp.qrContent}"
        )
        assertEquals(120L, resp.expiresIn, "会话 TTL 必须为 120s")
        assertEquals("PENDING", resp.status)

        val entry = store.getValue("authn:qr:session:${resp.qrToken}")
        val storedTtlMs = entry.expiresAtMs - System.currentTimeMillis()
        assertTrue(storedTtlMs in 119_000..120_000, "Redis TTL 必须为 120s，实际 ${storedTtlMs}ms")

        val again = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)
        assertNotEquals(resp.qrToken, again.qrToken, "两次 create 的 qrToken 必须不同（128-bit 随机）")
    }

    @Test
    fun `create with configured origin prefixes qrContent`() {
        val scoped = QrLoginSessionService(
            redisTemplate = redisTemplate,
            tokenService = tokenService,
            membershipRepository = membershipRepository,
            tenantRepository = tenantRepository,
            identityRepository = identityRepository,
            loginAttemptService = loginAttemptService,
            confirmOrigin = "https://login.example.com/",
            portalBaseUrl = "https://auth.uiam.net",
        )
        val resp = scoped.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)
        assertEquals("https://login.example.com/qr-confirm#t=${resp.qrToken}", resp.qrContent)
    }

    @Test
    fun `create with unknown tenantCode fails fast`() {
        `when`(tenantRepository.findTenantByCode("crm-404")).thenReturn(null)
        assertThrows<ProblemException> {
            service.create(QrLoginSessionCreateReq(tenantCode = "crm-404"), clientIp)
        }
    }

    // ---------- poll ----------

    @Test
    fun `poll pending session returns PENDING without leaking token or identity`() {
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        val resp = service.poll(created.qrToken, clientIp)

        assertEquals("PENDING", resp.status)
        assertNull(resp.token, "PENDING 轮询不得携带 token（不泄露 identity）")
    }

    @Test
    fun `poll unknown or expired session fails with business error`() {
        assertThrows<ProblemException> { service.poll("no-such-qr-token", clientIp) }
    }

    // ---------- confirm + 一次性领取 ----------

    @Test
    fun `confirm then poll returns token once and session becomes CONSUMED`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101", appName = "acme"), clientIp)

        val confirmed = service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        assertEquals("CONFIRMED", confirmed.status)
        assertNull(confirmed.token, "confirm 响应不携带 token，token 由 poll 一次性交付")

        val first = service.poll(created.qrToken, clientIp)
        assertEquals("CONFIRMED", first.status, "领取时返回 CONFIRMED")
        assertNotNull(first.token, "CONFIRMED 轮询必须一次性携带 AuthTokenResp")
        assertEquals("qr-access-token", first.token?.accessToken)

        val second = service.poll(created.qrToken, clientIp)
        assertEquals("CONSUMED", second.status, "token 交付后会话转 CONSUMED")
        assertNull(second.token, "CONSUMED 轮询不得再次返回 token")

        val claimsCaptor = claimsCaptor()
        verify(tokenService).generateToken(
            eq(501L), eq("alice") ?: "", eq("crm-40101") ?: "",
            eq(10L) ?: 0L, eq("Tenant crm-40101") ?: "", eq("crm-40101-login-client") ?: "",
            any(), claimsCaptor.capture()
        )
        assertEquals(identityUuid, claimsCaptor.value["identity_uuid"], "签发必须携带 identity_uuid claim")
    }

    @Test
    fun `confirm shrinks confirmed session ttl to 30s`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")

        val entry = store.getValue("authn:qr:session:${created.qrToken}")
        val ttlMs = entry.expiresAtMs - System.currentTimeMillis()
        assertTrue(ttlMs in 29_000..30_000, "CONFIRMED 写回后 TTL 必须收缩到 30s，实际 ${ttlMs}ms")
    }

    @Test
    fun `confirm binds scanner tenant when session created without tenantCode`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = null, appName = null), clientIp)

        service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")

        val resp = service.poll(created.qrToken, clientIp)
        assertNotNull(resp.token, "未绑定租户的会话由扫描端绑定后可领取 token")

        val claimsCaptor = claimsCaptor()
        verify(tokenService).generateToken(
            eq(501L), eq("alice") ?: "", eq("crm-40101") ?: "",
            eq(10L) ?: 0L, eq("Tenant crm-40101") ?: "", eq("crm-40101-login-client") ?: "",
            any(), claimsCaptor.capture()
        )
    }

    @Test
    fun `confirm with mismatched tenant is rejected and session stays PENDING`() {
        stubScannerWorld(scannerTenantCode = "crm-99999")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(
                created.qrToken,
                scannerJwt(tenantCode = "crm-99999", tenantId = 99L),
                clientIp,
                "UIAM-Mobile/1.0"
            )
        }

        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "校验失败会话保持 PENDING")
    }

    // ---------- task-14：flow_token 回填（spec §6.3） ----------

    @Test
    fun `创建带 flow_token 时 confirm 服务端反查回填 poll 携带 flow continuation`() {
        stubScannerWorld(scannerTenantCode = "crm-10001")
        val continuation = net.uiam.authn.flow.domain.resp.FlowInstanceResp(
            flowToken = "ftok-qr",
            state = "PENDING",
            currentStage = net.uiam.authn.flow.domain.resp.StageDescriptor(
                bindingUuid = "b-mfa", stageType = "MFA_VALIDATE", title = "MFA 二次验证",
            ),
        )
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-qr", 501L, 501L)).thenReturn(continuation)

        // flow_token 在创建时写入 QR 会话存储
        val created = service.create(
            QrLoginSessionCreateReq(tenantCode = "crm-10001", flowToken = "ftok-qr"), clientIp
        )

        // confirm 通过后服务端反查 flow 会话回填（手机确认端点不加参数）
        val confirmed = service.confirm(created.qrToken, scannerJwt(tenantCode = "crm-10001"), clientIp, "UIAM-Mobile/1.0")
        assertEquals("CONFIRMED", confirmed.status)
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-qr", 501L, 501L)

        // poll 返回体带 flow 字段；H1（修复轮 1）：登录未完成（补 MFA）→ 不交付登录 token
        val polled = service.poll(created.qrToken, clientIp)
        assertNull(polled.token, "PENDING continuation 时 poll 不得交付登录 token（服务端硬强制）")
        assertNotNull(polled.flow, "poll 返回体必须携带 flow continuation")
        assertEquals("PENDING", polled.flow?.state)
        assertEquals("MFA_VALIDATE", polled.flow?.currentStage?.stageType)

        // 拦截不消费会话：重复轮询幂等可见 continuation（MFA 完成后凭 flow 发放的 token 登录）
        val repolled = service.poll(created.qrToken, clientIp)
        assertEquals("CONFIRMED", repolled.status)
        assertNull(repolled.token)
        assertEquals("PENDING", repolled.flow?.state)
    }

    @Test
    fun `回填 COMPLETED 时 result 剥离 token 走 poll 既有字段`() {
        stubScannerWorld(scannerTenantCode = "crm-10001")
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-qr", 501L, 501L)).thenReturn(
            net.uiam.authn.flow.domain.resp.FlowInstanceResp(
                flowToken = "ftok-qr",
                state = "COMPLETED",
                result = net.uiam.authn.flow.domain.resp.FlowTokenResultResp(accessToken = "flow-jwt"),
            )
        )

        val created = service.create(
            QrLoginSessionCreateReq(tenantCode = "crm-10001", flowToken = "ftok-qr"), clientIp
        )
        service.confirm(created.qrToken, scannerJwt(tenantCode = "crm-10001"), clientIp, "UIAM-Mobile/1.0")

        val polled = service.poll(created.qrToken, clientIp)
        assertEquals("COMPLETED", polled.flow?.state)
        assertNull(polled.flow?.result, "flow 字段不重复下发 token（登录 token 走 poll 既有 token 字段）")
        assertEquals("qr-access-token", polled.token?.accessToken)
    }

    @Test
    fun `flow 会话过期（宽松口径 null）登录照常 flow 为空`() {
        stubScannerWorld(scannerTenantCode = "crm-10001")
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-qr", 501L, 501L)).thenReturn(null)

        val created = service.create(
            QrLoginSessionCreateReq(tenantCode = "crm-10001", flowToken = "ftok-qr"), clientIp
        )
        val confirmed = service.confirm(created.qrToken, scannerJwt(tenantCode = "crm-10001"), clientIp, "UIAM-Mobile/1.0")
        assertEquals("CONFIRMED", confirmed.status, "flow 会话过期不得中断扫码确认")

        val polled = service.poll(created.qrToken, clientIp)
        assertNotNull(polled.token, "无 flow 时登录照常交付")
        assertNull(polled.flow)
    }

    @Test
    fun `不带 flow_token 回填零交互旧行为零变化`() {
        stubScannerWorld(scannerTenantCode = "crm-10001")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-10001"), clientIp)

        service.confirm(created.qrToken, scannerJwt(tenantCode = "crm-10001"), clientIp, "UIAM-Mobile/1.0")
        val polled = service.poll(created.qrToken, clientIp)

        assertNotNull(polled.token)
        assertNull(polled.flow)
        verifyNoInteractions(flowBackfill)
    }

    // ---------- C1：人/机器判别（M2M spec 回退规则） ----------

    @Test
    fun `legacy token with only membership_id is rejected as machine`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        // 无 principal_type 的历史机器 token：含 membership_id(SA) 但不含 user_id
        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(withUserId = false), clientIp, "uiam-m2m/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "拒绝后未消耗会话")
    }

    @Test
    fun `client principal type cannot confirm`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(principalType = "client"), clientIp, "uiam-client/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status)
    }

    @Test
    fun `machine principal cannot confirm`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(
                created.qrToken,
                scannerJwt(principalType = "machine"),
                clientIp,
                "uiam-m2m/1.0"
            )
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status)
    }

    @Test
    fun `deny rejects machine principal`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.deny(created.qrToken, scannerJwt(principalType = "machine"), clientIp, "uiam-m2m/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "机器 token 拒绝后会话保持 PENDING")
    }

    // ---------- I2：identity uuid 缺失 fail-closed ----------

    @Test
    fun `confirm fails closed when identity uuid cannot be resolved`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        `when`(identityRepository.findIdentityById(500L)).thenReturn(null)
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "identity 缺失不消耗会话")
    }

    @Test
    fun `confirm fails closed when membership has no identity binding`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        `when`(membershipRepository.findMembershipById(501L)).thenReturn(
            MembershipEntity(
                id = 501L, uuid = "m-501", tenantId = 10L, spaceId = 0L,
                username = "alice", status = 1, identityId = null
            )
        )
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status)
    }

    // ---------- I3：membership↔目标租户强不变量 fail-closed ----------

    @Test
    fun `confirm fails closed when membership does not belong to target tenant`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        // token 租户声明与目标一致（tenant_code=crm-40101），但 membership 行挂在别的租户
        `when`(membershipRepository.findMembershipById(501L)).thenReturn(
            MembershipEntity(
                id = 501L, uuid = "m-501", tenantId = 99L, spaceId = 0L,
                username = "alice", status = 1, identityId = 500L
            )
        )
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "跨租户 membership 不消耗会话")
    }

    @Test
    fun `confirm fails closed when membership tenant is null`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        `when`(membershipRepository.findMembershipById(501L)).thenReturn(
            MembershipEntity(
                id = 501L, uuid = "m-501", tenantId = null, spaceId = 0L,
                username = "alice", status = 1, identityId = 500L
            )
        )
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "tenantId=null 不允许 fail-open")
    }

    // ---------- I4：confirm/deny 原子占位 ----------

    @Test
    fun `confirm claim loser is rejected atomically and session stays untouched`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)
        val key = "authn:qr:session:${created.qrToken}"
        // 模拟并发 confirm 已抢到占位：delete 恒 false（doReturn 避免触发既有 any() 应答把 key 删掉）
        org.mockito.Mockito.doReturn(false).`when`(redisTemplate).delete(key)

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("PENDING", service.poll(created.qrToken, clientIp).status, "占位输家不得改写会话")
    }

    @Test
    fun `second confirm is rejected without duplicate success audit`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)
        service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }

        val captor = ArgumentCaptor.forClass(RecordLoginAttemptReq::class.java)
        verify(loginAttemptService, atLeastOnce()).recordAttempt(
            captor.capture() ?: RecordLoginAttemptReq(username = "", success = false)
        )
        assertEquals(1, captor.allValues.count { it.success }, "成功审计只允许一条（不重复成功）")
    }

    @Test
    fun `second deny is rejected with already handled semantics`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)
        service.deny(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")

        assertThrows<ProblemException> {
            service.deny(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
        assertEquals("DENIED", service.poll(created.qrToken, clientIp).status)
    }

    // ---------- deny ----------

    @Test
    fun `deny marks session DENIED and later confirm fails`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        val denied = service.deny(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        assertEquals("DENIED", denied.status)

        val polled = service.poll(created.qrToken, clientIp)
        assertEquals("DENIED", polled.status)
        assertNull(polled.token, "DENIED 会话不得签发 token")

        assertThrows<ProblemException> {
            service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")
        }
    }

    // ---------- 审计 ----------

    @Test
    fun `confirm records QR_CONFIRM login attempt audit`() {
        stubScannerWorld(scannerTenantCode = "crm-40101")
        val created = service.create(QrLoginSessionCreateReq(tenantCode = "crm-40101"), clientIp)

        service.confirm(created.qrToken, scannerJwt(), clientIp, "UIAM-Mobile/1.0")

        val captor = ArgumentCaptor.forClass(RecordLoginAttemptReq::class.java)
        verify(loginAttemptService, times(1)).recordAttempt(
            captor.capture() ?: RecordLoginAttemptReq(username = "", success = false)
        )
        val audit = captor.value
        assertEquals(LoginTypeEnum.QR_CONFIRM, audit.loginType, "审计 loginType 必须为 QR_CONFIRM")
        assertEquals(true, audit.success)
        assertEquals("alice", audit.username)
        assertEquals(clientIp, audit.ipAddress)
        assertEquals("UIAM-Mobile/1.0", audit.userAgent)
        assertEquals(10L, audit.tenantId)
    }

    // ---------- helpers ----------

    private fun stubScannerWorld(scannerTenantCode: String) {
        if (scannerTenantCode != "crm-40101") {
            `when`(tenantRepository.findTenantByCode(scannerTenantCode)).thenReturn(
                TenantEntity().apply {
                    // id 与 membership stub 的 tenantId（10L）一致：confirm 的强不变量
                    // membership.tenantId == tenant.id（fail-closed 防跨租户借道）
                    id = 10L
                    code = scannerTenantCode
                    name = "Tenant $scannerTenantCode"
                    status = 1
                }
            )
        }
        `when`(membershipRepository.findMembershipById(501L)).thenReturn(
            MembershipEntity(
                id = 501L, uuid = "m-501", tenantId = 10L, spaceId = 0L,
                username = "alice", status = 1, identityId = 500L
            )
        )
        `when`(identityRepository.findIdentityById(500L)).thenReturn(
            IdentityEntity(id = 500L, uuid = identityUuid)
        )
    }

    private fun scannerJwt(
        membershipId: Long = 501L,
        tenantId: Long = 10L,
        tenantCode: String = "crm-40101",
        principalType: String? = null,
        withUserId: Boolean = true,
    ): Jwt {
        val builder = Jwt.withTokenValue("scanner-token")
            .header("alg", "RS256")
            .subject("alice")
            .claim("membership_id", membershipId)
            .claim("tenant_id", tenantId)
            .claim("tenant_code", tenantCode)
            .expiresAt(Instant.now().plusSeconds(600))
        if (withUserId) {
            builder.claim("user_id", membershipId)
        }
        principalType?.let { builder.claim("principal_type", it) }
        return builder.build()
    }

    private fun stubGenerateToken() {
        `when`(
            tokenService.generateToken(
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(), any()
            )
        ).thenReturn(
            AuthTokenResp(
                accessToken = "qr-access-token", tokenType = "Bearer",
                expiresIn = 3600, refreshToken = "qr-refresh-token"
            )
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun claimsCaptor(): ArgumentCaptor<Map<String, String>> =
        ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, String>>
}
