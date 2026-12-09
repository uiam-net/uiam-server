package net.uiam.protocol.oidc.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.slf4j.LoggerFactory
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import net.uiam.db.tables.AuthnApplications
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * UIAM 自定义 RegisteredClient 仓储。
 *
 * 从 `authn_applications` 表加载 OAuth2 客户端信息（经 jOOQ），兼容 Spring Authorization
 * Server 的 [RegisteredClientRepository] 接口。已从 JdbcTemplate 迁移至 jOOQ DSL，
 * RegisteredClient 装配逻辑（JSON 解析 / grant-type 默认值 / 密钥重编码）原样保留。
 *
 * @author UIAM Team
 */
class UiamRegisteredClientRepository(
    private val dsl: DSLContext,
    private val passwordEncoder: PasswordEncoder,
    private val oauth2Properties: net.uiam.protocol.oidc.config.OAuth2Properties =
        net.uiam.protocol.oidc.config.OAuth2Properties()
) : RegisteredClientRepository {

    private val logger = LoggerFactory.getLogger(UiamRegisteredClientRepository::class.java)

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthnApplications.AUTHN_APPLICATIONS
    private val table = t
    private val allFields = t.fields()

    override fun save(registeredClient: RegisteredClient) {
        val existingClient = findById(registeredClient.id)
        if (existingClient == null) {
            insertClient(registeredClient)
        } else {
            updateClient(registeredClient)
        }
    }

    override fun findById(id: String): RegisteredClient? {
        // RegisteredClient.id 取自应用主键（bigint，原实现按字符串读取）。
        // 生成字段 t.ID 为 Long，故将字符串 id 解析回 Long 后按主键匹配。
        val pk = id.toLongOrNull() ?: return null
        val record = dsl.select(*allFields)
            .from(table)
            .where(t.DELETED_AT.isNull)
            // 024：停用应用不得换新 token——status=0/-1（SUSPENDED/LOCKED）视同客户端不存在（401 invalid_client）
            .and(t.STATUS.gt(0.toShort()))
            .and(t.ID.eq(pk))
            .fetchOne() ?: return null
        rehashLegacyPlaintextSecret(record)
        return mapToRegisteredClient(record)
    }

    override fun findByClientId(clientId: String): RegisteredClient? {
        val record = dsl.select(*allFields)
            .from(table)
            .where(t.DELETED_AT.isNull)
            // 024：同 findById——status 过滤使 AuthorizationServerConfig 注释
            // "自动验证 status 字段"名实相符（此前只过滤软删除）
            .and(t.STATUS.gt(0.toShort()))
            .and(t.CLIENT_ID.eq(clientId))
            .fetchOne() ?: return null
        rehashLegacyPlaintextSecret(record)
        return mapToRegisteredClient(record)
    }

    /**
     * 存量明文密钥首读重哈希：DB 中非 `{` 前缀的 client_secret 在首次读取时
     * 一次性 BCrypt 写回，清除库内明文（新链路写入的均为 `{bcrypt}` 哈希，不会命中）。
     *
     * 条件更新（WHERE client_secret_encrypted = 原明文）避免并发下覆盖刚被 reset-secret
     * 替换的新哈希；写失败仅告警，不阻断客户端加载（内存中仍按编码值使用）。
     */
    private fun rehashLegacyPlaintextSecret(record: Record) {
        val secret = record[t.CLIENT_SECRET_ENCRYPTED] ?: return
        if (secret.startsWith("{")) {
            return
        }
        val pk = record[t.ID] ?: return
        val encoded = "{bcrypt}${passwordEncoder.encode(secret)}"
        try {
            val updated = dsl.update(table)
                .set(t.CLIENT_SECRET_ENCRYPTED, encoded)
                .where(t.ID.eq(pk))
                .and(t.CLIENT_SECRET_ENCRYPTED.eq(secret))
                .execute()
            if (updated > 0) {
                logger.info("Rehashed legacy plaintext client secret on first read: clientId={}", record[t.CLIENT_ID])
            }
        } catch (e: Exception) {
            logger.warn("Failed to rehash legacy plaintext client secret: clientId={}", record[t.CLIENT_ID], e)
        }
    }

    private fun insertClient(client: RegisteredClient) {
        // 不支持通过 RegisteredClientRepository 创建应用
        // 请使用 ApplicationAdminService 创建应用
        logger.warn("insertClient called but not supported. Use ApplicationAdminService instead.")
    }

    private fun updateClient(client: RegisteredClient) {
        // 不支持通过 RegisteredClientRepository 更新应用
        // 请使用 ApplicationAdminService 更新应用
        logger.warn("updateClient called but not supported. Use ApplicationAdminService instead.")
    }

    /**
     * 把 jOOQ [Record] 装配为 Spring Security [RegisteredClient]。
     *
     * 迁移自原 `registeredClientRowMapper`（基于 ResultSet），逻辑原样保留：
     * JSON 列解析（grant_types / scopes / custom_client_metadata）、按应用类型（M2M vs Traditional）
     * 的兜底默认值、运行时明文密钥 BCrypt 重编码。仅把 `rs.getXxx("col")` 换成 `record[FIELD]`。
     */
    private fun mapToRegisteredClient(record: Record): RegisteredClient {
        // 解析应用类型，用于兜底默认值（M2M 与交互式应用 grant_types/scopes 不同）
        val appType = record[t.TYPE] ?: "Traditional"
        val isMachineToMachine = appType == "MachineToMachine"

        // 解析 authentication_method (单值)
        val authMethod = record[t.AUTHENTICATION_METHOD] ?: "client_secret_basic"

        // 解析 allowed_grant_types (JSON 数组字符串)
        // 兜底值按应用类型区分：M2M 默认 client_credentials + refresh_token；
        // 其他应用默认 password + authorization_code + refresh_token
        val grantTypesJson = record[t.ALLOWED_GRANT_TYPES]
        val parsedGrantTypes: List<String> = try {
            JacksonUtils.parseList(grantTypesJson, String::class.java) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
        val grantTypes = if (parsedGrantTypes.isNotEmpty()) {
            parsedGrantTypes
        } else if (isMachineToMachine) {
            // P2: M2M 应用默认支持 token-exchange（RFC 8693），让 client 能换出
            // 代表用户的 delegated token。否则 provider 的 grant-type 校验会拒绝。
            listOf("client_credentials", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange")
        } else {
            listOf("password", "authorization_code", "refresh_token")
        }

        // 解析 allowed_scopes (JSON 数组字符串)
        val scopesJson = record[t.ALLOWED_SCOPES]
        val parsedScopes: List<String> = try {
            JacksonUtils.parseList(scopesJson, String::class.java) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
        val scopes = if (parsedScopes.isNotEmpty()) {
            parsedScopes
        } else if (isMachineToMachine) {
            listOf("openid", "profile")
        } else {
            listOf("openid", "profile", "email")
        }

        // redirect_uris：优先正式列 REDIRECT_URIS（093），回退 custom_client_metadata（历史数据）
        val redirectUrisFromColumn: List<String> = try {
            record[t.REDIRECT_URIS]?.let { JacksonUtils.parseList(it, String::class.java) } ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
        val redirectUrisFromMetadata: List<String> = try {
            val metadata = JacksonUtils.parseMap(record[t.CUSTOM_CLIENT_METADATA]) ?: emptyMap()
            val redirectUrisValue = metadata["redirect_uris"]
            if (redirectUrisValue is List<*>) {
                @Suppress("UNCHECKED_CAST")
                redirectUrisValue as List<String>
            } else {
                emptyList()
            }
        } catch (e: Exception) {
            emptyList()
        }
        val redirectUris = redirectUrisFromColumn.ifEmpty { redirectUrisFromMetadata }

        // post_logout_redirect_uris（006）：优先正式列，回退 custom_client_metadata（同 093 惯例）；
        // 皆空则空集合——SAS 校验器据此拒绝未注册的 post_logout_redirect_uri（规范行为）
        val postLogoutUris: List<String> = try {
            record[t.POST_LOGOUT_REDIRECT_URIS]
                ?.let { JacksonUtils.parseList(it, String::class.java) } ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }.ifEmpty {
            try {
                val metadata = JacksonUtils.parseMap(record[t.CUSTOM_CLIENT_METADATA]) ?: emptyMap()
                val value = metadata["post_logout_redirect_uris"]
                if (value is List<*>) value.filterIsInstance<String>() else emptyList()
            } catch (e: Exception) {
                emptyList()
            }
        }

        // SAS RegisteredClient.build() 要求 redirectUris 非空——无显式回调的行统一占位。
        // 占位是精确匹配白名单（仅此一个 URI 通过），不是"任意来源放行"；
        // 公共客户端额外告警：创建侧已强制显式回调，走到这里说明 DB 被手工改过。
        val isPublicClient = authMethod == "none"
        val finalRedirectUris = if (redirectUris.isEmpty()) {
            if (isPublicClient) {
                logger.warn("Public client (none) has no redirect_uris, falling back to placeholder: {}", record[t.CLIENT_ID])
            }
            listOf("http://localhost:8081/authorized")
        } else {
            redirectUris
        }

        // 解析 token 设置
        val accessTokenValidity = record[t.ACCESS_TOKEN_VALIDITY] ?: 0
        val refreshTokenValidity = record[t.REFRESH_TOKEN_VALIDITY] ?: 0

        // 应用主键为 bigint，RegisteredClient.id 为字符串，故转字符串
        // 主键由数据库保证非空，故此处断言非空（与原实现读取 String 的语义一致）
        val clientId = record[t.ID]!!.toString()
        val clientBuilder = RegisteredClient.withId(clientId)
            .clientId(record[t.CLIENT_ID])

        record[t.CREATED_AT]?.let { clientBuilder.clientIdIssuedAt(toOffsetDateTime(it).toInstant()) }

        return clientBuilder
            .clientSecret(
                when (val secret = record[t.CLIENT_SECRET_ENCRYPTED]) {
                    is String -> {
                        // 不打印 secret 本体（即使是编码格式也属于敏感信息）。
                        // DB 明文密钥在此现场 BCrypt 重编码；已是 {bcrypt}/{none} 等编码格式则原样使用。
                        if (secret.startsWith("{")) {
                            secret
                        } else {
                            "{bcrypt}${passwordEncoder.encode(secret)}"
                        }
                    }
                    null -> {
                        // 公共客户端（none）与 private_key_jwt（钉扎公钥认证）本就无 secret，属正常；
                        // 其余机密客户端缺 secret 才告警
                        if (!isPublicClient && authMethod != "private_key_jwt") {
                            logger.warn("Client secret is null, using empty string")
                        }
                        ""
                    }
                    else -> {
                        logger.warn("Client secret is unexpected type, using empty string")
                        ""
                    }
                }
            )
            .clientName(record[t.NAME])
            .clientAuthenticationMethods { methods: MutableSet<ClientAuthenticationMethod> ->
                // 根据 authentication_method 字段添加对应的认证方法
                when (authMethod) {
                    "client_secret_post" -> methods.add(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                    "private_key_jwt" -> methods.add(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
                    "tls_client_auth" -> methods.add(ClientAuthenticationMethod.TLS_CLIENT_AUTH)
                    // 公共客户端（SPA/移动端/CLI，093/093）：无 secret，唯一防线是强制 PKCE
                    "none" -> methods.add(ClientAuthenticationMethod.NONE)
                    else -> methods.add(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                }
            }
            .authorizationGrantTypes { types: MutableSet<AuthorizationGrantType> ->
                grantTypes.forEach { types.add(AuthorizationGrantType(it)) }
            }
            .redirectUris { uris: MutableSet<String> ->
                finalRedirectUris.forEach { uris.add(it) }
            }
            .postLogoutRedirectUris { uris: MutableSet<String> ->
                postLogoutUris.forEach { uris.add(it) }
            }
            .scopes { scopeSet: MutableSet<String> ->
                scopes.forEach { scopeSet.add(it) }
            }
            .clientSettings(
                ClientSettings.builder()
                    // 093/091/002：PKCE 与 consent 按行读取（此前硬编码 false，公共客户端失去唯一防线）；
                    // 公共客户端强制 PKCE（创建侧已校验，此处兜底）
                    .requireAuthorizationConsent((record[t.REQUIRE_CONSENT] ?: false) || isPublicClient)
                    .requireProofKey(
                        (record[t.REQUIRE_PROOF_KEY] ?: false)
                            || isPublicClient
                            || oauth2Properties.forcePkceAuthCode
                    )
                    // P1: stash 应用级元数据供 JwtTokenCustomizer 读取，免去额外 DB 查询。
                    // client_credentials token 产生时 customizer 从这里取 tenant_id，
                    // 让机器主体 token 携带租户身份，不再是无身份的匿名 token。
                    .setting("uiam.tenant_id", record[t.TENANT_ID])
                    .setting("uiam.application_id", record[t.ID])
                    .setting("uiam.is_machine", isMachineToMachine)
                    .setting("uiam.cross_tenant", record[t.IS_CROSS_TENANT] ?: false)
                    .apply {
                        // 025：private_key_jwt 的钉扎公钥随行加载——断言验签器
                        // （UiamJwtClientAssertionDecoderFactory）从这里取公钥（库内钉扎，不出网）
                        if (authMethod == "private_key_jwt") {
                            record[t.JWK_SET]?.takeIf { it.isNotBlank() }?.let { pinned ->
                                setting(
                                    net.uiam.protocol.oidc.authentication.UiamJwtClientAssertionDecoderFactory.PINNED_JWK_SET,
                                    pinned
                                )
                            }
                        }
                        // B9：受信任客户端的 token-exchange 扩展 claim / TTL 策略（零 DB 迁移，挂 custom_client_metadata）
                        val customMetadata = try {
                            JacksonUtils.parseMap(record[t.CUSTOM_CLIENT_METADATA])
                        } catch (e: Exception) {
                            null
                        }
                        net.uiam.protocol.oidc.authentication.TokenExchangeClaimPolicy
                            .fromMetadata(customMetadata)
                            ?.let { policy ->
                                setting(
                                    net.uiam.protocol.oidc.authentication.TokenExchangeClaimPolicy.CLIENT_SETTING_KEY,
                                    policy
                                )
                            }
                        // Batch 2A：受信任平台 Broker 客户端策略（托管型数字员工 target_agent_uuid 换票）
                        net.uiam.authn.domain.model.AgentBrokerPolicy
                            .fromMetadata(customMetadata)
                            ?.let { brokerPolicy ->
                                setting(
                                    net.uiam.authn.domain.model.AgentBrokerPolicy.CLIENT_SETTING_KEY,
                                    brokerPolicy
                                )
                            }
                        // Batch 2D：客户端信任等级（优先 custom_client_metadata，回落 registration_source）
                        val trustLevel = customMetadata?.get("client_trust_level")?.toString()?.trim()?.uppercase()
                            ?.takeIf { it.isNotBlank() }
                            ?: net.uiam.protocol.oidc.config.ClientTrustLevels.fromRegistrationSource(
                                record[t.REGISTRATION_SOURCE]
                            )
                        if (trustLevel != null) {
                            setting(
                                net.uiam.protocol.oidc.config.ClientTrustLevels.CLIENT_SETTING_KEY,
                                trustLevel
                            )
                        }
                    }
                    .build()
            )
            .tokenSettings(
                TokenSettings.builder()
                    .accessTokenTimeToLive(
                        run {
                            val configured = java.time.Duration.ofSeconds(accessTokenValidity.toLong())
                            val isDelegation = grantTypes.contains(
                                "urn:ietf:params:oauth:grant-type:token-exchange"
                            )
                            val cap = java.time.Duration.ofSeconds(oauth2Properties.delegationMaxTtlSeconds)
                            if (isDelegation && configured > cap) cap else configured
                        }
                    )
                    .refreshTokenTimeToLive(java.time.Duration.ofSeconds(refreshTokenValidity.toLong()))
                    // 005：refresh 复用/轮换 per-client 可配（默认 false=轮换，与 /v1/refresh 语义对齐）；
                    // 公共客户端无论列值一律强制轮换（093 既有规则）
                    .reuseRefreshTokens(!isPublicClient && (record[t.REUSE_REFRESH_TOKENS] ?: false))
                    // 092：设备码 TTL（SAS 默认 5min 偏短，输码确认链路按 10min 放宽）
                    .deviceCodeTimeToLive(java.time.Duration.ofMinutes(10))
                    .build()
            )
            .build()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
