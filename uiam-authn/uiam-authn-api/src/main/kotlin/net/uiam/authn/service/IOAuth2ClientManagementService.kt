package net.uiam.authn.service

import tech.zhenbei.unilibs.rest.pagination.PageResult
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient

/**
 * OAuth2 客户端管理服务接口
 * 
 * @author UIAM Team
 */
interface IOAuth2ClientManagementService {

    /**
     * 创建标准 OAuth2 客户端
     * 
     * @param clientId 客户端ID
     * @param clientSecret 客户端密钥（明文）
     * @param clientName 客户端名称
     * @param redirectUris 重定向URI列表
     * @return RegisteredClient
     */
    fun createClient(
        clientId: String,
        clientSecret: String,
        clientName: String,
        redirectUris: Set<String>
    ): RegisteredClient

    /**
     * 创建公开客户端（Public Client）
     * 
     * @param clientId 客户端ID
     * @param clientName 客户端名称
     * @param redirectUris 重定向URI列表
     * @return RegisteredClient
     */
    fun createPublicClient(
        clientId: String,
        clientName: String,
        redirectUris: Set<String>
    ): RegisteredClient

    /**
     * 创建设备客户端（Device Client）
     * 
     * @param clientId 客户端ID
     * @param clientName 客户端名称
     * @return RegisteredClient
     */
    fun createDeviceClient(
        clientId: String,
        clientName: String
    ): RegisteredClient

    /**
     * 根据客户端ID查询客户端
     * 
     * @param clientId 客户端ID
     * @return RegisteredClient 或 null
     */
    fun findByClientId(clientId: String): RegisteredClient?

    /**
     * 根据ID查询客户端
     *
     * @param id 客户端记录ID（UUID字符串）
     * @return RegisteredClient 或 null
     */
    fun findById(id: String): RegisteredClient?

    /**
     * 更新客户端
     *
     * @param client 客户端对象
     */
    fun updateClient(client: RegisteredClient)

    /**
     * 删除客户端
     *
     * @param id 客户端记录ID（UUID字符串）
     */
    fun deleteClient(id: String)

    /**
     * 重置客户端密钥
     * 
     * @param clientId 客户端ID
     * @param newSecret 新密钥（明文）
     * @return 更新后的客户端
     */
    fun resetClientSecret(clientId: String, newSecret: String): RegisteredClient

    /**
     * 查询所有客户端
     * 
     * @return 客户端列表
     */
    fun findAllClients(): List<RegisteredClient>

}
