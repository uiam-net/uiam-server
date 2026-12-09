package net.uiam.connector.github

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

/**
 * GitHub OAuth App 配置。
 *
 * 字段对应 GitHub OAuth App 创建后的凭证（https://github.com/settings/developers）。
 * 存储在 `connector_configs.config` JSON 列，由 [net.uiam.connector.github.GithubProvider.configClass] 反序列化。
 *
 * @property clientId    GitHub OAuth App 的 Client ID（形如 `Iv1.xxxxxxxx`）
 * @property clientSecret GitHub OAuth App 的 Client Secret
 */
data class GithubConfig(
    @field:JsonProperty("clientId")
    val clientId: String = "",

    @field:JsonProperty("clientSecret")
    val clientSecret: String = "",
) : ConnectorConfig()
