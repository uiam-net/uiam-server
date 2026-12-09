package net.uiam.authn.service.impl

import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2ClientManagementService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * OAuth2 客户端管理服务实现
 *
 * 提供客户端的注册、查询、更新、删除等管理功能
 *
 * 功能：
 * - 动态客户端注册（Dynamic Client Registration）
 * - 客户端查询和更新
 * - 客户端密钥重置
 *
 * @author UIAM Team
 */
@Service("oauth2ClientManagementService")
open class OAuth2ClientManagementServiceImpl(
    private val applicationRepository: ApplicationRepository,
    private val passwordEncoder: PasswordEncoder,
    private val clientRepository: RegisteredClientRepository
) : IOAuth2ClientManagementService {

    /**
     * 创建标准的 OAuth2 客户端
     *
     * 支持授权码模式、刷新令牌、客户端凭证模式
     *
     * 093：真实落库 authn_applications（此前 RegisteredClientRepository.save() 是 no-op）。
     */
    override fun createClient(
        clientId: String,
        clientSecret: String,
        clientName: String,
        redirectUris: Set<String>
    ): RegisteredClient {
        val entity = net.uiam.authn.domain.entity.ApplicationEntity(
            clientId = clientId,
            name = clientName,
            clientName = clientName,
            type = "Traditional",
            tenantId = net.uiam.core.context.RequestContext.getTenantId() ?: 0L,
            createdAt = java.time.OffsetDateTime.now(),
            updatedAt = java.time.OffsetDateTime.now(),
            status = 1,
            authenticationMethod = "client_secret_basic",
            secret = encodeClientSecret(clientSecret),
            redirectUris = toJsonArray(redirectUris.toList()),
            allowedGrantTypes = toJsonArray(
                listOf("authorization_code", "refresh_token", "client_credentials")
            ),
            allowedScopes = toJsonArray(
                listOf(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL, "offline_access")
            )
        )
        applicationRepository.insertApp(entity)
        return clientRepository.findByClientId(clientId)
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "客户端创建后无法回读: $clientId")
    }

    /**
     * 创建公开客户端（Public Client）
     *
     * 用于移动应用、单页应用等无法安全存储密钥的场景，强制使用 PKCE
     *
     * 093：真实落库 authn_applications（此前 save() 是 no-op，返回内存对象 id="0"，重启即消失）。
     */
    override fun createPublicClient(
        clientId: String,
        clientName: String,
        redirectUris: Set<String>
    ): RegisteredClient {
        if (redirectUris.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "公共客户端必须配置 redirect_uris")
        }
        val entity = net.uiam.authn.domain.entity.ApplicationEntity(
            clientId = clientId,
            name = clientName,
            clientName = clientName,
            type = "SPA",
            tenantId = net.uiam.core.context.RequestContext.getTenantId() ?: 0L,
            createdAt = java.time.OffsetDateTime.now(),
            updatedAt = java.time.OffsetDateTime.now(),
            status = 1,
            authenticationMethod = "none",
            requireProofKey = true,
            requireConsent = true,
            redirectUris = toJsonArray(redirectUris.toList()),
            allowedGrantTypes = toJsonArray(listOf("authorization_code", "refresh_token")),
            allowedScopes = toJsonArray(listOf(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL))
        )
        applicationRepository.insertApp(entity)
        return clientRepository.findByClientId(clientId)
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "公共客户端创建后无法回读: $clientId")
    }

    /**
     * 创建设备客户端（Device Client）
     *
     * 用于设备码授权流程（Device Code Flow），适用于输入受限的设备（智能电视/游戏机）
     *
     * 092/093：真实落库 authn_applications（此前 save() 是 no-op）。
     */
    override fun createDeviceClient(
        clientId: String,
        clientName: String
    ): RegisteredClient {
        val entity = net.uiam.authn.domain.entity.ApplicationEntity(
            clientId = clientId,
            name = clientName,
            clientName = clientName,
            type = "Native",
            tenantId = net.uiam.core.context.RequestContext.getTenantId() ?: 0L,
            createdAt = java.time.OffsetDateTime.now(),
            updatedAt = java.time.OffsetDateTime.now(),
            status = 1,
            authenticationMethod = "none",
            requireProofKey = true,
            requireConsent = true,
            allowedGrantTypes = toJsonArray(
                listOf("urn:ietf:params:oauth:grant-type:device_code", "refresh_token")
            ),
            allowedScopes = toJsonArray(listOf(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL))
        )
        applicationRepository.insertApp(entity)
        return clientRepository.findByClientId(clientId)
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "设备客户端创建后无法回读: $clientId")
    }

    /**
     * 根据客户端ID查询客户端
     *
     * @param clientId 客户端ID
     * @return RegisteredClient 或 null
     */
    override fun findByClientId(clientId: String): RegisteredClient? {
        return clientRepository.findByClientId(clientId)
    }

    /**
     * 根据ID查询客户端
     *
     * @param id 客户端记录ID（UUID字符串）
     * @return RegisteredClient 或 null
     */
    override fun findById(id: String): RegisteredClient? {
        return clientRepository.findById(id)
    }

    /**
     * 更新客户端
     *
     * @param client 客户端对象
     */
    override fun updateClient(client: RegisteredClient) {
        clientRepository.save(client)
    }

    /**
     * 删除客户端
     *
     * @param id 客户端记录ID（UUID字符串）
     */
    override fun deleteClient(id: String) {
        // 改用应用仓储的软删除（与全系统一致：deleted_at 置位，而非物理删除）。
        // 原实现是硬 DELETE，会留下孤儿数据且与 deleted_at IS NULL 过滤约定不符。
        applicationRepository.softDeleteApp(requireDatabaseId(id))
    }

    /**
     * 重置客户端密钥
     *
     * @param clientId 客户端ID
     * @param newSecret 新密钥（明文，会自动加密）
     * @return 更新后的客户端
     */
    override fun resetClientSecret(clientId: String, newSecret: String): RegisteredClient {
        // 023：旧实现走 clientRepository.save()——UiamRegisteredClientRepository 更新是
        // no-op（管理面统一走 ApplicationAdminService），此路径从未生效过。
        // 保留接口契约：落库用主列替换语义（与 022 reset-secret 一致）
        val app = applicationRepository.findAppByClientId(clientId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $clientId")
        app.secret = encodeClientSecret(newSecret)
        app.updatedAt = java.time.OffsetDateTime.now()
        applicationRepository.updateApp(app)
        return clientRepository.findByClientId(clientId)
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "客户端密钥重置后无法回读: $clientId")
    }

    /**
     * 查询所有客户端
     *
     * @return 客户端列表
     */
    override fun findAllClients(): List<RegisteredClient> {
        return applicationRepository.listAllAppIds()
            .mapNotNull { id -> findById(id.toString()) }
    }

    /**
     * 分页查询客户端列表
     *
     * @param current 当前页
     * @param size 每页大小
     * @param tenantId 租户ID（可选）
     * @param clientId 客户端ID（可选，模糊查询）
     * @return 分页结果
     */
    private fun requireDatabaseId(id: String): Long {
        return id.toLongOrNull()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Invalid client id: $id")
    }


    /** 将字符串列表序列化为 JSON 数组字符串（allowed_grant_types / allowed_scopes / redirect_uris 列存储） */
    private fun toJsonArray(list: List<String>): String {
        return tech.zhenbei.unilibs.common.util.json.JacksonUtils.convertJsonStr(list) ?: "[]"
    }

    private fun encodeClientSecret(secret: String): String {
        // {bcrypt} 前缀与主创建链路（022）一致；裸哈希会被行映射当明文二次编码，导致客户端永远无法认证
        return "{bcrypt}" + passwordEncoder.encode(secret)
    }
}
