package net.uiam.authn.onetime

import net.uiam.authn.config.SpacePasswordPolicy
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import java.security.SecureRandom
import kotlin.math.min

/**
 * 一次性密码生成器（D3）。
 *
 * `SecureRandom`，16 位，字符集为大写、小写、数字与 `!@#$%^&*-_+=?`
 * （去掉易混淆字符 `0O1lI|` 等），保证四类各至少一个；生成后必须通过
 * [PasswordUtils.validatePassword] 与 [SpacePasswordPolicy.default] 的
 * `validate(…, username)`，不通过则重新生成（上限防御，统计上不可达）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
object OneTimePasswordGenerator {

    /** D3 固定长度 */
    const val LENGTH = 16

    /** 单次签发的重试上限（防御性；策略不通过的生成概率统计上可忽略） */
    private const val MAX_ATTEMPTS = 128

    private const val UPPERCASE = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val LOWERCASE = "abcdefghijkmnpqrstuvwxyz"
    private const val DIGITS = "23456789"
    private const val SPECIAL = "!@#\$%^&*-_+=?"
    private const val ALL = UPPERCASE + LOWERCASE + DIGITS + SPECIAL

    private val random = SecureRandom()

    /**
     * 生成一个满足 unilibs 密码强度校验与系统默认空间密码策略的一次性密码。
     * [username] 传入成员用户名（策略的 forbidUsername 检查用；可空）。
     */
    fun generate(username: String? = ""): String {
        repeat(MAX_ATTEMPTS) {
            val candidate = randomWithAllClasses()
            val strengthOk = PasswordUtils.validatePassword(candidate).isValid
            val policyOk = SpacePasswordPolicy.default().validate(candidate, username ?: "").valid
            if (strengthOk && policyOk) {
                return candidate
            }
        }
        // 统计上不可达：四类齐备的 16 位随机串恒过两套校验（forbidUsername 由重试兜底）
        throw IllegalStateException("one-time password generation failed policy validation")
    }

    /** 四类各取一 + 余位全字符集随机，Fisher-Yates 打乱。 */
    private fun randomWithAllClasses(): String {
        val chars = CharArray(LENGTH)
        chars[0] = UPPERCASE[random.nextInt(UPPERCASE.length)]
        chars[1] = LOWERCASE[random.nextInt(LOWERCASE.length)]
        chars[2] = DIGITS[random.nextInt(DIGITS.length)]
        chars[3] = SPECIAL[random.nextInt(SPECIAL.length)]
        for (i in 4 until LENGTH) {
            chars[i] = ALL[random.nextInt(ALL.length)]
        }
        for (i in LENGTH - 1 downTo 1) {
            val j = random.nextInt(i + 1)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return String(chars, 0, min(LENGTH, chars.size))
    }
}
