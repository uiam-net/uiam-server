package net.uiam.authn.onetime

import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.config.SpacePasswordPolicy
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 一次性密码生成器（D3）与 `secret_metadata` 标记 codec（D1）单测。
 *
 * - 生成：16 位、字符集合规、四类各至少一个、恒过 unilibs 强度校验与默认空间策略、
 *   连续抽样不重复；类中无 logger，明文结构上不可能进日志。
 * - codec：round-trip、缺列 / 坏 JSON / 空白一律 null（登录按无标记处理）、过期判定。
 *
 * @author UIAM Team
 */
class OneTimePasswordGeneratorTest {

    private val charsetRegex = Regex("^[A-Za-z0-9!@#$%^&*\\-_+=?]{16}$")

    @Test
    fun `generated password is 16 chars from the approved charset with all four classes`() {
        repeat(64) {
            val pw = OneTimePasswordGenerator.generate("zhangsan")
            // 断言消息不携带生成明文（秘密卫生，同 E2E masked 口径）
            assertTrue(charsetRegex.matches(pw), "密码必须为 16 位且只含合规字符集: length=${pw.length}")
            assertTrue(pw.any { it.isUpperCase() }, "必须含大写（样本类别计数不达标）")
            assertTrue(pw.any { it.isLowerCase() }, "必须含小写（样本类别计数不达标）")
            assertTrue(pw.any { it.isDigit() }, "必须含数字（样本类别计数不达标）")
            assertTrue(pw.any { !it.isLetterOrDigit() }, "必须含特殊字符（样本类别计数不达标）")
        }
    }

    @Test
    fun `generated password passes password utils validation and the default space policy`() {
        repeat(64) {
            val pw = OneTimePasswordGenerator.generate("zhangsan")
            assertTrue(PasswordUtils.validatePassword(pw).isValid, "必须过 PasswordUtils.validatePassword")
            assertTrue(SpacePasswordPolicy.default().validate(pw, "zhangsan").valid, "必须过默认空间密码策略")
        }
    }

    @Test
    fun `generated passwords do not contain the username and are not repeated`() {
        val seen = mutableSetOf<String>()
        repeat(64) {
            val pw = OneTimePasswordGenerator.generate("zhangsan")
            assertTrue(!pw.lowercase().contains("zhangsan"), "不得包含用户名")
            assertTrue(seen.add(pw), "连续 64 次抽样不应出现重复（SecureRandom 16 位空间）")
        }
    }

    @Test
    fun `marker codec round-trips issued_at expires_at issued_by and reason`() {
        val now = OffsetDateTime.of(2026, 12, 7, 8, 0, 0, 0, ZoneOffset.UTC)
        val marker = OneTimePasswordMarker(
            issuedAt = now,
            expiresAt = now.plusHours(24),
            issuedBy = "01980000-0000-7000-8000-00000000aa01",
            reason = OneTimePasswordMarkerCodec.REASON_HR_ISSUED,
        )
        val json = OneTimePasswordMarkerCodec.write(marker)
        assertTrue(json.contains(OneTimePasswordMarkerCodec.KEY), "JSON 必须嵌在 one_time_password 键下")
        assertTrue(json.contains("hr_issued"), "reason 固定 hr_issued")

        val parsed = OneTimePasswordMarkerCodec.read(json)
        assertNotNull(parsed)
        assertEquals(now.toInstant(), parsed.issuedAt.toInstant())
        assertEquals(now.plusHours(24).toInstant(), parsed.expiresAt.toInstant())
        assertEquals("01980000-0000-7000-8000-00000000aa01", parsed.issuedBy)
        assertEquals("hr_issued", parsed.reason)
    }

    @Test
    fun `marker codec treats blank garbage and missing key as no marker`() {
        assertNull(OneTimePasswordMarkerCodec.read(null))
        assertNull(OneTimePasswordMarkerCodec.read(""))
        assertNull(OneTimePasswordMarkerCodec.read("not json at all"))
        assertNull(OneTimePasswordMarkerCodec.read("""{"other": {}}"""), "无 one_time_password 键 = 无标记")
    }

    @Test
    fun `marker expiry follows the expires_at column boundary`() {
        val now = OffsetDateTime.of(2026, 12, 7, 8, 0, 0, 0, ZoneOffset.UTC)
        val marker = OneTimePasswordMarker(
            issuedAt = now,
            expiresAt = now.plusHours(24),
            issuedBy = null,
            reason = "hr_issued",
        )
        assertEquals(false, marker.isExpired(now))
        assertEquals(false, marker.isExpired(now.plusHours(23).plusMinutes(59)))
        assertEquals(true, marker.isExpired(now.plusHours(24)), "now ≥ expires_at 即过期")
        assertEquals(true, marker.isExpired(now.plusHours(25)))
    }

    @Test
    fun `marker written with missing required columns reads as no marker`() {
        // 缺 expires_at → 必要列缺失 → null（防御坏数据，登录按无标记处理）
        val json = """{"one_time_password": {"issued_at": "2026-12-07T08:00:00Z", "reason": "hr_issued"}}"""
        assertNull(OneTimePasswordMarkerCodec.read(json))
    }
}
