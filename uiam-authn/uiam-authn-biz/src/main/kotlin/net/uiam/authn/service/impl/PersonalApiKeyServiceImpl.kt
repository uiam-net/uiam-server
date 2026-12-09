package net.uiam.authn.service.impl

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.service.IPermissionService
import net.uiam.authn.domain.dto.ApiKeyIntrospectResp
import net.uiam.authn.domain.dto.ApiKeyLiveStatus
import net.uiam.authn.domain.dto.CreateApiKeyReq
import net.uiam.authn.domain.dto.CreateApiKeyResp
import net.uiam.authn.domain.dto.ApiKeyItemResp
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.search.ApiKeyRsqlFilterAdapter
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.OffsetDateTime

@Service
class PersonalApiKeyServiceImpl(
    private val credentialStore: CredentialRepository,
    private val membershipRepository: MembershipRepository,
    private val identityRepository: IdentityRepository,
    private val tenantRepository: TenantRepository,
    private val roleRepository: RoleRepository,
    private val permissionService: IPermissionService
) : IPersonalApiKeyService {

    companion object {
        private const val KEY_PREFIX = "sk-proj-"
        private const val RANDOM_LENGTH = 32
        private const val MAX_KEYS_PER_USER = 5
        private val CHAR_POOL = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray()
        private val logger = LoggerFactory.getLogger(PersonalApiKeyServiceImpl::class.java)
    }

    override fun createApiKey(membershipId: Long, tenantId: Long, req: CreateApiKeyReq, createdBy: Long): CreateApiKeyResp {
        val normalizedRoleIds = req.normalizedRoleIds()
        if (req.usesCustomRoleScope() && normalizedRoleIds.isNullOrEmpty()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "role_ids 不能为空")
        }

        val existingCount = credentialStore.countActiveApiKeysByCreatedBy(createdBy)
        if (existingCount >= MAX_KEYS_PER_USER) {
            throwError(ErrorCodeEnum.API_KEY_LIMIT_EXCEEDED, "每个用户最多创建 $MAX_KEYS_PER_USER 个 API Key")
        }

        val rawKey = generateRawKey()
        val keyHash = sha256(rawKey)
        val preview = buildPreview(rawKey)

        val entity = CredentialEntity().apply {
            this.membershipId = membershipId
            this.tenantId = tenantId
            this.scopeType = CredentialEntity.SCOPE_TENANT
            this.credentialType = CredentialEntity.TYPE_PERSONAL_API_KEY
            this.identifier = keyHash
            this.secretMetadata = buildMetadataJson(req.name, preview, req.roleScope, normalizedRoleIds)
            this.isPrimary = false
            this.expiresAt = req.expiresAt
            this.status = CredentialEntity.STATUS_ACTIVE
            this.createdBy = createdBy
        }
        credentialStore.insert(entity)

        val now = OffsetDateTime.now()
        return CreateApiKeyResp(
            id = entity.uuid ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "API Key UUID 未生成"),
            internalId = entity.id,
            name = req.name,
            key = rawKey,
            prefix = KEY_PREFIX,
            preview = preview,
            expiresAt = req.expiresAt,
            createdAt = now
        )
    }

    override fun listApiKeys(createdBy: Long, tenantId: Long): List<ApiKeyItemResp> {
        val credentials = credentialStore.listApiKeysByCreatedBy(createdBy)
        return credentials.map(::toItemResp)
    }

    override fun pageApiKeysByFilter(
        createdBy: Long,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ApiKeyItemResp> {
        // filter 编译为 DB 侧谓词；createdBy + 凭证类型 + 软删基线由仓储层强制追加
        val extra = ApiKeyRsqlFilterAdapter.parse(filter)
        return credentialStore.pageApiKeysByFilter(
            createdBy = createdBy,
            extraCondition = extra,
            orderBy = ApiKeyRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).let { page ->
            PageResult.of(
                page.data.map(::toItemResp),
                page.pagination.total,
                page.pagination.page,
                page.pagination.size
            )
        }
    }

    private fun toItemResp(cred: CredentialEntity): ApiKeyItemResp {
        val meta = parseMetadata(cred.secretMetadata)
        val roleScope = meta["role_scope"] ?: "full"
        val roleIds = parseRoleIds(meta["role_ids"])
        return ApiKeyItemResp(
            id = cred.uuid ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "API Key UUID 不存在: ${cred.id ?: "unknown"}"),
            internalId = cred.id,
            name = meta["name"] ?: "未命名",
            prefix = KEY_PREFIX,
            preview = meta["raw_key_preview"] ?: "",
            status = cred.status ?: CredentialEntity.STATUS_ACTIVE,
            roleScope = roleScope,
            roleIds = roleIds,
            lastUsedAt = cred.lastUsedAt,
            expiresAt = cred.expiresAt,
            createdAt = cred.createdAt ?: OffsetDateTime.now()
        )
    }

    override fun revokeApiKey(apiKeyId: String, createdBy: Long?) {
        val credential = credentialStore.findActiveApiKeyByUuid(apiKeyId)
            ?: throwError(ErrorCodeEnum.API_KEY_NOT_FOUND, "API Key 不存在")

        if (createdBy != null && credential.createdBy != createdBy) {
            throwError(ErrorCodeEnum.API_KEY_NOT_FOUND, "API Key 不存在")
        }
        if (credential.status == CredentialEntity.STATUS_REVOKED) {
            throwError(ErrorCodeEnum.API_KEY_REVOKED, "API Key 已被撤销")
        }

        credential.status = CredentialEntity.STATUS_REVOKED
        credentialStore.update(credential)
    }

    override fun introspectApiKey(rawKey: String): ApiKeyIntrospectResp {
        val credentials = credentialStore.listActiveApiKeys()

        val computedHash = sha256(rawKey)
        val credential = credentials.find { cred ->
            val id = cred.identifier
            id != null && MessageDigest.isEqual(
                computedHash.toByteArray(StandardCharsets.UTF_8),
                id.toByteArray(StandardCharsets.UTF_8)
            )
        }

        if (credential == null || !credential.isActive() || credential.isExpired()) {
            return ApiKeyIntrospectResp(active = false)
        }

        // 主体与租户状态检查：创建者被禁用 / 主体 membership 被禁用 / 租户停用或过期 → active=false
        val creator = credential.createdBy?.let { membershipRepository.findMembershipById(it) }
        if (creator != null && creator.status != MembershipEntity.STATUS_ACTIVE) {
            return ApiKeyIntrospectResp(active = false)
        }
        val membership = credential.membershipId?.let { membershipRepository.findMembershipById(it) }
        if (membership == null || membership.status != MembershipEntity.STATUS_ACTIVE) {
            return ApiKeyIntrospectResp(active = false)
        }
        val tenant = credential.tenantId?.let { tenantRepository.findTenantById(it) }
        if (tenant == null || tenant.status != 1 ||
            (tenant.expireTime != null && tenant.expireTime!!.isBefore(OffsetDateTime.now()))
        ) {
            return ApiKeyIntrospectResp(active = false)
        }

        val meta = parseMetadata(credential.secretMetadata)
        val roleScope = meta["role_scope"] ?: "full"
        val roleIds = parseRoleIds(meta["role_ids"])

        // full 模式：展开所属 membership 的有效角色；custom 模式：角色即 metadata 中的自定义集合
        val effectiveRoleIds = if (roleScope == "full") {
            credential.membershipId?.let { permissionService.getUserEffectiveRoles(it) }
                ?.mapNotNull { role -> role.id }
                ?.takeIf { it.isNotEmpty() }
        } else {
            roleIds
        }

        // 自然人身份锚点：沿用 membership.identityId → IdentityRepository.findIdentityById（与 authn 登录签发同源）
        val identityUuid = membership.identityId
            ?.let { identityRepository.findIdentityById(it) }
            ?.takeIf { !it.isDeleted() }
            ?.uuid

        return ApiKeyIntrospectResp(
            active = true,
            keyId = credential.uuid,
            internalKeyId = credential.id,
            membershipId = membership.uuid,
            internalMembershipId = credential.membershipId,
            tenantId = tenant.uuid,
            internalTenantId = credential.tenantId,
            tenantCode = tenant.code,
            username = creator?.username ?: membership.username,
            identifier = creator?.phone ?: creator?.email ?: creator?.username,
            createdBy = creator?.uuid,
            internalCreatedBy = credential.createdBy,
            name = meta["name"],
            roleScope = roleScope,
            roleIds = roleIds,
            effectiveRoleIds = effectiveRoleIds,
            expiresAt = credential.expiresAt,
            createdAt = credential.createdAt,
            lastUsedAt = credential.lastUsedAt,
            identityUuid = identityUuid,
            status = "active"
        )
    }

    override fun getApiKeyLiveStatus(uuid: String): ApiKeyLiveStatus? {
        val credential = credentialStore.findActiveApiKeyByUuid(uuid) ?: return null

        // 与 introspectApiKey 同一语义：key 本身 + 创建者/主体/租户实时状态，
        // 任一不满足 → active=false（不携带治理信息）
        if (!credential.isActive() || credential.isExpired()) {
            return ApiKeyLiveStatus(active = false)
        }
        val creator = credential.createdBy?.let { membershipRepository.findMembershipById(it) }
        if (creator != null && creator.status != MembershipEntity.STATUS_ACTIVE) {
            return ApiKeyLiveStatus(active = false)
        }
        val membership = credential.membershipId?.let { membershipRepository.findMembershipById(it) }
        if (membership == null || membership.status != MembershipEntity.STATUS_ACTIVE) {
            return ApiKeyLiveStatus(active = false)
        }
        val tenant = credential.tenantId?.let { tenantRepository.findTenantById(it) }
        if (tenant == null || tenant.status != 1 ||
            (tenant.expireTime != null && tenant.expireTime!!.isBefore(OffsetDateTime.now()))
        ) {
            return ApiKeyLiveStatus(active = false)
        }

        val meta = parseMetadata(credential.secretMetadata)
        val roleScope = meta["role_scope"] ?: "full"
        val roleIds = parseRoleIds(meta["role_ids"])
        val effectiveRoleIds = if (roleScope == "full") {
            credential.membershipId?.let { permissionService.getUserEffectiveRoles(it) }
                ?.mapNotNull { role -> role.id }
                .orEmpty()
        } else {
            roleIds.orEmpty()
        }

        return ApiKeyLiveStatus(active = true, roleScope = roleScope, effectiveRoleIds = effectiveRoleIds)
    }

    private fun generateRawKey(): String {
        val random = SecureRandom()
        val chars = CharArray(RANDOM_LENGTH) { CHAR_POOL[random.nextInt(CHAR_POOL.size)] }
        return "$KEY_PREFIX${chars.concatToString()}"
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(input.toByteArray(Charsets.UTF_8))
        return hash.joinToString("") { "%02x".format(it) }
    }

    private fun buildPreview(rawKey: String): String {
        if (rawKey.length <= 12) return rawKey
        val first = rawKey.substring(0, 8)
        val last = rawKey.takeLast(4)
        return "$first${"*".repeat(24)}$last"
    }

    private fun buildMetadataJson(name: String, preview: String, roleScope: String, roleIds: List<String>?): String {
        val objectMapper = JsonMapper.builder().findAndAddModules().build()
        val map = linkedMapOf<String, Any>(
            "name" to name,
            "prefix" to KEY_PREFIX,
            "raw_key_preview" to preview,
            "role_scope" to roleScope
        )
        if (roleScope == "custom" && !roleIds.isNullOrEmpty()) {
            map["role_ids"] = roleIds.joinToString(",")
        }
        return objectMapper.writeValueAsString(map)
    }

    private fun parseMetadata(json: String?): Map<String, String> {
        if (json.isNullOrBlank()) return emptyMap()
        return try {
            val objectMapper = JsonMapper.builder().findAndAddModules().build()
            val node = objectMapper.readTree(json)
            val result = mutableMapOf<String, String>()
            node.properties().forEach { entry ->
                result[entry.key] = if (entry.value.isArray) {
                    entry.value.mapNotNull { child -> child.asText().takeIf { it.isNotBlank() } }.joinToString(",")
                } else {
                    entry.value.asText()
                }
            }
            result
        } catch (e: Exception) {
            logger.warn("解析 API Key metadata 失败: {}", e.message)
            emptyMap()
        }
    }

    private fun parseRoleIds(raw: String?): List<String>? {
        if (raw.isNullOrBlank()) return null
        val parsed = raw.split(",").mapNotNull { value ->
            value.trim().takeIf { it.isNotBlank() }
        }
        return parsed.ifEmpty { null }
    }
}
