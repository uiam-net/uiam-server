package net.uiam.connector.weoa

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

/**
 * 微信公众号（服务号）配置
 *
 * 微信公众号网页授权需要 App ID 和 App Secret。
 * 事件回调接入（task-8）还需要"服务器配置"的 Token / EncodingAESKey：
 * - token：微信 GET/POST 回调的签名校验（signature = sha1(token, timestamp, nonce)）
 * - aesKey：明文模式可不填；兼容模式/安全模式下 POST 报文为 AES 密文，需解密
 *
 * 向后兼容：四个字段都有默认值，旧的仅 appId/appSecret 的 config JSON 可正常解析；
 * 未配置 token 时事件回调验签必然失败（事件通道不可用），不影响既有 OAuth 登录。
 */
data class WeoaConfig(
    @field:JsonProperty("appId")
    val appId: String = "",
    @field:JsonProperty("appSecret")
    val appSecret: String = "",
    @field:JsonProperty("token")
    val token: String = "",
    @field:JsonProperty("aesKey")
    val aesKey: String = "",
) : ConnectorConfig()
