package net.uiam.protocol.oidc.dto

/**
 * 密钥对生成请求
 *
 * @property algorithm 密钥算法（RS256, ES256 等）
 * @property keySize 密钥大小（RSA: 2048, 4096；EC: 取决于曲线）
 */
data class GenerateKeyPairRequest(
    val algorithm: String = "RS256",
    val keySize: Int = 2048
)

/**
 * 密钥操作请求
 *
 * @property kid 密钥 ID
 * @property message 操作说明
 */
data class CryptoKeyRequest(
    val kid: String,
    val message: String?
)

/**
 * 密钥激活请求
 *
 * @property kid 密钥 ID
 */
data class ActivateKeyRequest(
    val kid: String
)

/**
 * 密钥停用请求
 *
 * @property kid 密钥 ID
 */
data class DeactivateKeyRequest(
    val kid: String
)

/**
 * 密钥撤销请求
 *
 * @property kid 密钥 ID
 */
data class RevokeKeyRequest(
    val kid: String
)
