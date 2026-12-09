package net.uiam.authn.service.impl

import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.resp.CaptchaResp
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.ILoginAttemptService
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.awt.Color
import java.awt.Font
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.time.Duration
import java.util.*
import javax.imageio.ImageIO
import kotlin.random.Random

/**
 * 验证码服务
 *
 * 生成和验证图形验证码
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class CaptchaServiceImpl(
    private val redisTemplate: RedisTemplate<String, Any>,
    private val loginSecurityProperties: LoginSecurityProperties,
    private val loginAttemptService: ILoginAttemptService
) : ICaptchaService {
    companion object {
        private const val CAPTCHA_KEY_PREFIX = "captcha:"
        private const val CAPTCHA_LENGTH = 4
        private val CAPTCHA_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 排除易混淆字符
    }

    /**
     * 生成验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @return 验证码数据（图片 Base64 和验证码 ID）
     */
    override fun generateCaptcha(sessionId: String): CaptchaResp {
        // 生成随机验证码文本
        val code = generateRandomCode(CAPTCHA_LENGTH)

        // 存储到 Redis（5 分钟有效）
        val key = captchaKey(sessionId)
        redisTemplate.opsForValue().set(
            key,
            code,
            Duration.ofMinutes(loginSecurityProperties.captchaThreshold.toLong())
        )

        // 生成图片
        val image = generateCaptchaImage(code)
        val imageBase64 = imageToBase64(image)

        return CaptchaResp(
            captchaId = sessionId,
            image = "data:image/png;base64,$imageBase64",
            expireIn = loginSecurityProperties.captchaThreshold * 60
        )
    }

    /**
     * 验证验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @param userInput 用户输入的验证码
     * @return 是否验证成功
     */
    override fun verifyCaptcha(sessionId: String, userInput: String): Boolean {
        if (!loginSecurityProperties.enableCaptcha) {
            return true
        }

        val key = captchaKey(sessionId)
        val storedCode = redisTemplate.opsForValue().get(key) as? String

        if (storedCode == null) {
            return false
        }

        // 验证成功后删除验证码（一次性使用）
        val isValid = storedCode.equals(userInput, ignoreCase = true)
        if (isValid) {
            redisTemplate.delete(key)
        }

        return isValid
    }

    /**
     * 刷新验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @return 新的验证码数据
     */
    override fun refreshCaptcha(sessionId: String): CaptchaResp {
        // 先删除旧的验证码
        val key = captchaKey(sessionId)
        redisTemplate.delete(key)

        return generateCaptcha(sessionId)
    }

    /**
     * 检查是否需要显示验证码
     *
     * @param identifier 用户标识（用户名或 IP）
     * @return 是否需要验证码
     */
    override fun needsCaptcha(identifier: String): Boolean {
        if (!loginSecurityProperties.enableCaptcha) {
            return false
        }

        val attemptCount = loginAttemptService.getFailureCount(null, identifier, loginSecurityProperties.attemptsWindowMinutes)
        return attemptCount >= loginSecurityProperties.captchaThreshold
    }

    /**
     * 生成随机验证码文本
     */
    private fun generateRandomCode(length: Int): String {
        return (1..length)
            .map { CAPTCHA_CHARS.random() }
            .joinToString("")
    }

    /**
     * 生成验证码图片
     */
    private fun generateCaptchaImage(code: String): BufferedImage {
        val width = 120
        val height = 40
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
        val graphics = image.createGraphics()

        // 填充背景
        graphics.color = Color.WHITE
        graphics.fillRect(0, 0, width, height)

        // 设置字体
        graphics.font = Font("Arial", Font.BOLD, 24)

        // 添加干扰线
        for (i in 0 until 5) {
            graphics.color = Color(
                Random.nextInt(256),
                Random.nextInt(256),
                Random.nextInt(256)
            )
            graphics.drawLine(
                Random.nextInt(width),
                Random.nextInt(height),
                Random.nextInt(width),
                Random.nextInt(height)
            )
        }

        // 绘制验证码文本
        for (i in code.indices) {
            graphics.color = Color(
                Random.nextInt(128),
                Random.nextInt(128),
                Random.nextInt(128)
            )
            graphics.drawString(
                code[i].toString(),
                20 + i * 22,
                28
            )
        }

        // 添加噪点
        for (i in 0 until 50) {
            graphics.color = Color(
                Random.nextInt(256),
                Random.nextInt(256),
                Random.nextInt(256)
            )
            graphics.fillOval(
                Random.nextInt(width),
                Random.nextInt(height),
                2,
                2
            )
        }

        graphics.dispose()
        return image
    }

    /**
     * 将图片转换为 Base64
     */
    private fun imageToBase64(image: BufferedImage): String {
        val outputStream = ByteArrayOutputStream()
        ImageIO.write(image, "png", outputStream)
        val imageBytes = outputStream.toByteArray()
        return Base64.getEncoder().encodeToString(imageBytes)
    }

    /**
     * 生成验证码 Key
     */
    private fun captchaKey(sessionId: String): String {
        return "$CAPTCHA_KEY_PREFIX$sessionId"
    }
}
