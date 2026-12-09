package net.uiam.protocol.oidc.domain.model

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 应用密钥数据
 *
 * 存储在 Application.oidcClientMetadata JSONB 字段中
 *
 * @author UIAM Team
 */
data class ApplicationKeyData(
    @field:JsonProperty("public_key")
    val publicKey: String? = null,

    @field:JsonProperty("private_key")
    val privateKey: String? = null,

    @field:JsonProperty("key_id")
    val keyId: String? = null,

    @field:JsonProperty("key_algorithm")
    val keyAlgorithm: String? = null,

    @field:JsonProperty("key_created_at")
    val keyCreatedAt: OffsetDateTime? = null,

    @field:JsonProperty("key_expires_at")
    val keyExpiresAt: OffsetDateTime? = null
) {
    companion object {
        /**
         * 从 JSON 字符串解析
         */
        fun fromJson(json: String?): ApplicationKeyData? {
            if (json.isNullOrBlank()) return null
            return try {
                tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build().readValue(json, ApplicationKeyData::class.java)
            } catch (e: Exception) {
                null
            }
        }

        /**
         * 创建空的密钥数据
         */
        fun empty() = ApplicationKeyData()
    }

    /**
     * 转换为 JSON 字符串
     */
    fun toJson(): String {
        return tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build().writeValueAsString(this)
    }

    /**
     * 检查密钥是否有效
     */
    fun isValid(): Boolean {
        return publicKey != null && privateKey != null &&
                (keyExpiresAt == null || keyExpiresAt!!.isAfter(OffsetDateTime.now()))
    }
}
