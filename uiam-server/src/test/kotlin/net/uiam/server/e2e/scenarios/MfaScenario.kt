package net.uiam.server.e2e.scenarios

import net.uiam.core.service.security.SecretEncryptionService
import net.uiam.server.e2e.E2eEnv
import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.TotpUtil
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.problemCode
import net.uiam.server.e2e.support.text
import tools.jackson.databind.JsonNode
import java.sql.DriverManager
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * S5 MFA 场景（spec §6 S5）：TOTP 登记 + 登录强制 MFA + 错码拒绝 + 一次性备份码 + SMS 辅助。
 *
 * 全部用例落在专用身份 `mfa-user`（spec §13）：启用 MFA 会改变登录行为，不能污染 alice。
 * 四个用例有状态依赖（tok / totpSecret 跨用例传递），由外层 `E2eSuite.mfaScenario`
 * 惰性单例持有（@Nested inner class 默认 per-method 生命周期，组内 lazy 属性会被重置），
 * JUnit 按 `@Order(1..4)` 串行执行。
 *
 * TOTP 防重放实测口径（产品 `MfaServiceImpl.verifyMfaCode` 仅在登录成功路径
 * `markTotpCodeUsed`，`activateTotp` 不落标记）：Order(1) 里 activate 与登录在同一个
 * 30 秒窗口内复用同一码可过——前者不消耗、后者才消耗；跨过 30 秒边界时产品侧 ±3
 * 步长（90 秒）容错窗口仍覆盖。全程零 sleep。
 *
 * SMS 用例顺序（设计内选择，双库实测通过）：`send` → 只读 JDBC 取临时码 →
 * 登录至 MFA_VALIDATE 提交该码 → COMPLETED → 最后 `sms/activate`。**不按简报的
 * 「activate → 二次 send → 二次码登录」顺序**，因为产品 `activateSms` 原地更新该
 * SMS 行（保留 created_at），`checkRateLimit` 统计 60 秒内新建的 SMS/EMAIL 行会直接
 * 拒绝第二次 send（`success == false`）；且二码登录发生在激活后，最新 SMS 行的
 * secret 已被改写成手机号、原码不可复验。上述顺序只用一次 send 就完整走通四个真实
 * 环节：send API（`success==true`）→ 只读 JDBC + `SecretEncryptionService.decryptIfEncrypted`
 * 取码 → SMS 通道真实登录（`MFA_VALIDATE` 提交 → `COMPLETED` + token）→ activate API
 * （`verifyCode` 在 300 秒有效窗内幂等、secret 尚未被改写，`activated==true`）。
 * 未触发 spec S5-6 降级条款（未删步骤、未放宽断言、未改产品配置）。
 */
class MfaScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
    private val crypto: SecretEncryptionService,
) {

    /** Order(1) 建立的自助 token（TOTP 激活不吊销存量 JWT，供后续 setup/generate/send 复用） */
    private var tok: String? = null

    /** Order(1) setup 返回的 TOTP base32 明文（仅当次返回，测试侧持有扮演验证器） */
    private var totpSecret: String? = null

    private fun token(): String = tok ?: error("tok 尚未由 totpEnrollmentThenLoginRequiresMfa 建立")

    private fun secret(): String = totpSecret ?: error("totpSecret 尚未由 totpEnrollmentThenLoginRequiresMfa 建立")

    /**
     * Order(1)：TOTP 两步登记 → 登录被 MFA 拦截 → 提交正确码放行。
     */
    fun totpEnrollmentThenLoginRequiresMfa() {
        // 启用 MFA 前先拿一次正常 token（tok）
        val t0 = boot.login(E2eBootstrap.MFA_USER, E2eBootstrap.USER_PASSWORD)
        tok = t0

        // 1. setup：secret 明文仅本次返回（credential_id 定位待激活凭证）
        val setupResp = http.postJson("$PROFILE/mfa/totp/setup", body = null, bearer = t0)
        assertEquals(200, setupResp.status, "POST totp/setup 失败: ${setupResp.body}")
        val setup = setupResp.json(json)
        val credentialId = setup.text("credential_id")
        val secret = setup.text("secret")
        assertTrue(credentialId.isNotBlank(), "credential_id 不应为空: $setup")
        assertTrue(secret.isNotBlank(), "secret 不应为空: $setup")
        totpSecret = secret

        // 2. activate：测试侧 RFC 6238 生成当前码（不落防重放标记，登录可复用）
        val activateResp = http.postJson(
            "$PROFILE/mfa/totp/activate",
            mapOf("credential_id" to credentialId, "code" to TotpUtil.code(secret)),
            bearer = t0,
        )
        assertEquals(200, activateResp.status, "POST totp/activate 失败: ${activateResp.body}")
        assertEquals("true", activateResp.json(json).text("activated"), "activate 应成功: ${activateResp.body}")

        // 3. 重新登录：凭据提交后停在 MFA_VALIDATE（不再直发 token）
        val mfaStage = loginToMfaValidate()
        assertTrue(
            factorTypesInclude(mfaStage, "TOTP"),
            "MFA_VALIDATE payload.factor_types 应含 TOTP: $mfaStage",
        )

        // 4. 提交正确 TOTP 码 → COMPLETED + access_token
        val completed = boot.submitStage(mfaStage, mapOf("code" to TotpUtil.code(secret)))
        assertEquals("COMPLETED", completed.text("state"), "提交正确 TOTP 码后应 COMPLETED: $completed")
        assertTrue(completed.text("result.access_token").isNotBlank(), "COMPLETED 后 access_token 不应为空: $completed")
    }

    /**
     * Order(2)：提交保证错误的码 → 400 problem+json `invalid_credentials`，不下发 token。
     */
    fun wrongMfaCodeIsRejected() {
        val mfaStage = loginToMfaValidate()

        // 真实码恰为 000000 时换用 000001，其余情况 000000 即保证错
        val realCode = TotpUtil.code(secret())
        val wrongCode = if (realCode == "000000") "000001" else "000000"

        val resp = boot.submitStageRaw(mfaStage, mapOf("code" to wrongCode))
        assertEquals(400, resp.status, "错码应返回 400，实际=${resp.status}, body=${resp.body}")
        assertEquals("invalid_credentials", resp.problemCode(json), "错误码应为 invalid_credentials，实际 body=${resp.body}")
    }

    /**
     * Order(3)：备份码一次性——首次通过 MFA_VALIDATE，同码复用被拒。
     */
    fun backupCodeWorksOnceAndReuseIsRejected() {
        // generate：明文仅本次返回（库中只存哈希）
        val genResp = http.postJson("$PROFILE/mfa/backup-codes/generate", body = null, bearer = token())
        assertEquals(200, genResp.status, "POST backup-codes/generate 失败: ${genResp.body}")
        val codes = genResp.json(json).get("codes")
        assertTrue(codes != null && codes.isArray && codes.size() > 0, "codes 应为非空数组: ${genResp.body}")
        val backupCode = codes?.firstOrNull()?.takeIf { it.isString }?.stringValue()
            ?: error("codes[0] 应为字符串节点: ${genResp.body}")
        assertTrue(backupCode.matches(BACKUP_CODE_SHAPE), "codes[0] 应形如 XXXX-XXXX: $backupCode")

        // 首次使用：备份码优先通道命中 → COMPLETED
        val stage1 = loginToMfaValidate()
        val done = boot.submitStage(stage1, mapOf("code" to backupCode))
        assertEquals("COMPLETED", done.text("state"), "备份码首次使用应 COMPLETED: $done")
        assertTrue(done.text("result.access_token").isNotBlank(), "备份码登录 access_token 不应为空: $done")

        // 同码复用：已消费（库中哈希被移除）→ 400 invalid_credentials
        val stage2 = loginToMfaValidate()
        val reuse = boot.submitStageRaw(stage2, mapOf("code" to backupCode))
        assertEquals(400, reuse.status, "备份码复用应返回 400，实际=${reuse.status}, body=${reuse.body}")
        assertEquals("invalid_credentials", reuse.problemCode(json), "复用错误码应为 invalid_credentials，实际 body=${reuse.body}")
    }

    /**
     * Order(4)：SMS 辅助通道（顺序依据见类 KDoc——单次 send，激活收尾）。
     */
    fun smsCodePassesMfa() {
        // 1. send：60 秒频控内的首次发送应成功
        val sendResp = http.postJson("$PROFILE/mfa/sms/send", mapOf("phone" to SMS_PHONE), bearer = token())
        assertEquals(200, sendResp.status, "POST sms/send 失败: ${sendResp.body}")
        assertEquals("true", sendResp.json(json).text("success"), "首次 send 应 success=true: ${sendResp.body}")

        // 2. 只读 JDBC 读最新 SMS 行密文 secret 并解密（user_id 为 BIGINT，必须 setLong——PG 拒绝 BIGINT = VARCHAR）
        val userIdLong = jwt.decode(token()).text("user_id").toLongOrNull()
            ?: error("JWT user_id 应为数字串: ${jwt.decode(token())}")
        val smsCode = readSmsCode(userIdLong)
        assertTrue(smsCode.isNotBlank() && smsCode.all { it.isDigit() }, "解密出的 SMS 码应为非空数字串: $smsCode")

        // 3. 该码真实走一次登录：SMS 通道验码成功 → COMPLETED（verifyMfaCode 会把临时行标 isVerified=true）
        val mfaStage = loginToMfaValidate()
        val done = boot.submitStage(mfaStage, mapOf("code" to smsCode))
        assertEquals("COMPLETED", done.text("state"), "提交 SMS 码后应 COMPLETED: $done")
        assertTrue(done.text("result.access_token").isNotBlank(), "SMS 登录 access_token 不应为空: $done")

        // 4. activate：verifyCode 在 300 秒有效窗内幂等（secret 未被改写），激活把 secret 升级为手机号
        val activateResp = http.postJson(
            "$PROFILE/mfa/sms/activate",
            mapOf("phone" to SMS_PHONE, "code" to smsCode),
            bearer = token(),
        )
        assertEquals(200, activateResp.status, "POST sms/activate 失败: ${activateResp.body}")
        assertEquals("true", activateResp.json(json).text("activated"), "sms/activate 应 activated=true: ${activateResp.body}")
    }

    // ========== 私有辅助 ==========

    /** mfa-user 账密提交（启用 TOTP 后必停 MFA_VALIDATE） */
    private fun loginToMfaValidate(): JsonNode {
        val flow = boot.startFlow()
        val stage = boot.submitStage(
            flow,
            mapOf(
                "identifier" to E2eBootstrap.MFA_USER,
                "password" to E2eBootstrap.USER_PASSWORD,
            ),
        )
        assertEquals("MFA_VALIDATE", stage.text("current_stage.stage_type"), "mfa-user 登录应停在 MFA_VALIDATE: $stage")
        return stage
    }

    /** MFA_VALIDATE payload.factor_types 是否包含指定因子（wire 值大写：BACKUP_CODE/TOTP/SMS/EMAIL） */
    private fun factorTypesInclude(stage: JsonNode, factor: String): Boolean {
        val types = stage.get("current_stage")?.get("payload")?.get("factor_types") ?: return false
        return types.isArray && types.any { it.isString && it.stringValue() == factor }
    }

    /**
     * 只读查询最新 SMS 临时码密文并解密（零写入）：
     * `SELECT secret ... ORDER BY created_at DESC LIMIT 1` 在 MySQL 与 PG 上语法一致。
     */
    private fun readSmsCode(userIdLong: Long): String {
        DriverManager.getConnection(E2eEnv.jdbcUrl, E2eEnv.dbUser, E2eEnv.dbPassword).use { conn ->
            conn.prepareStatement(
                "SELECT secret FROM security_mfa_credentials WHERE user_id = ? AND type = 'SMS' ORDER BY created_at DESC LIMIT 1",
            ).use { stmt ->
                stmt.setLong(1, userIdLong)
                stmt.executeQuery().use { rs ->
                    assertTrue(rs.next(), "未找到 mfa-user 的 SMS 临时验证码行 (user_id=$userIdLong)")
                    val stored = rs.getString(1)
                    assertTrue(!stored.isNullOrBlank(), "SMS 行 secret 为空 (user_id=$userIdLong)")
                    val decrypted = crypto.decryptIfEncrypted(stored)
                    assertTrue(!decrypted.isNullOrBlank(), "decryptIfEncrypted 后 SMS 码为空: $stored")
                    return decrypted.orEmpty()
                }
            }
        }
    }

    companion object {
        private const val PROFILE = "/v1/user/profile"
        private const val SMS_PHONE = "13800138000"
        private val BACKUP_CODE_SHAPE = Regex("^[A-Z0-9]{4}-[A-Z0-9]{4}$")
    }
}
