package net.uiam.protocol.oidc.domain.enums

/**
 * 密钥使用状态（状态机）
 *
 * 状态转换流程：
 * FUTURE → ACTIVE → PASSIVE → OBSOLETE
 *
 * 特殊路径：
 * FUTURE/ACTIVE/PASSIVE → REVOKED（紧急撤销）
 *
 * @author UIAM Team
 */
enum class KeyUseStatusEnum(val value: String, val description: String, val priorityRange: IntRange) {

    /**
     * 预发布状态
     *
     * - 在 JWKS 中可见（可选）
     * - 不用于签发 Token
     * - 用于预热：让资源服务器提前拉取公钥
     * - priority: 0（不参与签名）
     */
    FUTURE("future", "预发布状态，不签发 Token，仅用于预热", 0..0),

    /**
     * 活跃状态
     *
     * - 在 JWKS 中可见
     * - 用于签发新的 Token
     * - 用于验证所有 Token
     * - priority: 100（最高优先级，用于签名）
     */
    ACTIVE("active", "活跃状态，用于签发新 Token + 验证旧 Token", 80..100),

    /**
     * 退役状态
     *
     * - 在 JWKS 中可见
     * - 不用于签发 Token
     * - 仅用于验证还没过期的存量 Token
     * - priority: 50（不参与签名）
     */
    PASSIVE("passive", "退役状态，不签发 Token，仅用于验证存量 Token", 40..60),

    /**
     * 废弃状态
     *
     * - 不在 JWKS 中可见
     * - 不用于任何操作
     * - 等待物理删除
     * - priority: 0
     */
    OBSOLETE("obsolete", "废弃状态，不在 JWKS 中暴露，等待删除", 0..0),

    /**
     * 紧急撤销状态
     *
     * - 立即从 JWKS 中移除
     * - 不用于任何操作
     * - 用于密钥泄露等紧急场景
     * - priority: 0
     */
    REVOKED("revoked", "紧急撤销状态，立即从 JWKS 中移除", 0..0);

    companion object {
        private val MAP = entries.associateBy { it.value }

        /**
         * 从值获取枚举
         */
        fun fromValue(value: String): KeyUseStatusEnum {
            return MAP[value] ?: throw IllegalArgumentException("Unknown key use status: $value")
        }

        /**
         * 所有在 JWKS 中可见的状态
         */
        val jwksVisibleStates: Set<KeyUseStatusEnum>
            get() = setOf(FUTURE, ACTIVE, PASSIVE)

        /**
         * 所有可用于签名的状态
         */
        val signingStates: Set<KeyUseStatusEnum>
            get() = setOf(ACTIVE)
    }
}
