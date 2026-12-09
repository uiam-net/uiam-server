package net.uiam.server.e2e.support

/**
 * E2E 失败消息脱敏器（秘密卫生，Task 12 复审 round 1 抽出为可单测的支持类）。
 *
 * 只用于**拼进断言失败消息之前**的响应体处理，绝不参与断言取值——脱敏错误只会
 * 损失排障信息，不会削弱任何断言。
 *
 * 覆盖三类泄漏源：
 * 1. 已登记秘密（场景字段随状态流转，如 `currentSecret`）；
 * 2. 显式传入秘密（**必须**优先用这个——创建/轮换响应里的明文 `client_secret`
 *    在登记进场景字段之前就要出现在消息里，依赖字段赋值顺序会漏，Task 12
 *    复审实证 Order 1/2 三个站点）；
 * 3. JWT 形态令牌（无条件脱敏：登录类失败响应若意外携带 access_token，
 *    消息不得把它打进测试输出）。
 *
 * @author UIAM Team
 */
object E2eSecretMasker {

    /** 统一掩码。 */
    const val MASK = "***"

    /** JSON 响应体里的令牌字段（值整体替换为 [MASK]，字段名保留以便排障）。 */
    private val TOKEN_FIELD_PATTERN = Regex(
        "\"(access_token|id_token|refresh_token|token_value)\"\\s*:\\s*\"[^\"]+\"",
    )

    /** 裸 JWT 三段式形态（eyJ 开头）——无字段名兜底。 */
    private val JWT_SHAPE_PATTERN = Regex("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")

    /**
     * 把 [body] 中出现的所有秘密替换为 [MASK]。
     *
     * @param secrets 显式传入的秘密（调用点已知、可能尚未登记进场景字段）
     * @param registered 场景已登记的秘密（如 currentSecret/currentSecretB）
     */
    fun mask(body: String, vararg secrets: String, registered: Collection<String> = emptyList()): String {
        var result = body
        (registered.asSequence() + secrets.asSequence())
            .filter { it.isNotBlank() }
            .distinct()
            .forEach { secret -> result = result.replace(secret, MASK) }
        result = TOKEN_FIELD_PATTERN.replace(result) { match ->
            "\"${match.groupValues[1]}\":\"$MASK\""
        }
        return JWT_SHAPE_PATTERN.replace(result, MASK)
    }
}
