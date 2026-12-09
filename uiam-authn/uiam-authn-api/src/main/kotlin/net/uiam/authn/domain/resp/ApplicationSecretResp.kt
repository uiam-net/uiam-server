package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 应用密钥一次性展示响应（仅创建/重置密钥的当次请求返回）
 *
 * 服务端只存 `{bcrypt}` 哈希，明文 secret 只出现在本响应中——
 * console 应渲染"请立即保存，关闭后无法再查看"提示；应用详情查询永远不返回 secret。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
data class ApplicationSecretResp(
    /** 应用 UUID */
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("client_id")
    val clientId: String? = null,

    @field:JsonProperty("name")
    val name: String? = null,

    /** 明文 client_secret——仅此一次返回，服务端不可再查；公共客户端（none 认证）为 null */
    @field:JsonProperty("client_secret")
    val clientSecret: String? = null,

    /** secret 暴露时间（一次性语义标记，console 据此渲染"仅此一次"提示） */
    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime = OffsetDateTime.now()
)
