package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.service.system.ITenantBaseService

@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationServiceImpl(
    private val applicationStore: ApplicationRepository,
    private val applicationKeyService: IApplicationKeyService,
    private val internalService: IApplicationKeyInternalService,
    private val tenantService: ITenantBaseService
) : IApplicationService {

    private val log = LoggerFactory.getLogger(ApplicationServiceImpl::class.java)

    override fun listActiveApplications(): List<ApplicationResp> {
        val entities = applicationStore.listActiveApps()
        return entities.map { toResp(it) }
    }

    override fun getById(id: String): ApplicationResp? {
        return findApplicationByIdentifier(id)?.let(::toResp)
    }

    override fun getByCode(code: String): ApplicationResp? {
        // code 映射到 client_id 字段
        val entity = applicationStore.findAppByClientId(code) ?: return null
        return toResp(entity)
    }

    override fun getTenantDefaultLoginApp(tenantId: Long): ApplicationResp? {
        log.info("查找租户默认登录应用: tenantId={}", tenantId)

        // 1. 先查找租户专属登录应用
        val tenant = tenantService.getById(tenantId)
        val tenantCode = tenant?.code

        log.debug("尝试查找租户专属登录应用: tenantCode={}", tenantCode)

        val app = applicationStore.findTenantDefaultLoginApp(tenantId, tenantCode)

        if (app != null) {
            log.info("找到租户默认登录应用: tenantId={}, clientId={}", tenantId, app.clientId)
            return toResp(app)
        }

        log.warn("未找到租户默认登录应用: tenantId={}", tenantId)
        return null
    }

    /**
     * 将 ApplicationEntity 转换为 ApplicationResp
     */
    private fun toResp(entity: ApplicationEntity): ApplicationResp {
        val objectMapper = tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build()
        val typeRef = object : tools.jackson.core.type.TypeReference<List<String>>() {}
        val tenant = entity.tenantId?.let { tenantService.getById(it) }

        // 解析 scopes 和 grantTypes（从 JSON 字符串）
        val scopes = try {
            entity.allowedScopes?.let {
                objectMapper.readValue(it, typeRef)
            } ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }

        val grantTypes = try {
            entity.allowedGrantTypes?.let {
                objectMapper.readValue(it, typeRef)
            } ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }

        return ApplicationResp(
            id = entity.uuid ?: throw IllegalStateException("应用UUID为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            code = entity.clientId ?: "",
            name = entity.name ?: "",
            description = entity.description,
            appType = entity.type ?: "Traditional",
            protocol = entity.protocol,
            clientId = entity.clientId ?: "",
            tenantId = tenant?.id,
            internalTenantId = entity.tenantId,
            redirectUris = emptyList(),  // TODO: 从相关表查询
            grantTypes = grantTypes,
            scopes = scopes,
            tokenEndpointAuthMethod = entity.authenticationMethod ?: "client_secret_basic",
            status = when (entity.status) {
                1 -> "ACTIVE"
                0 -> "DRAFT"
                else -> "DRAFT"
            },
            isDefaultLogin = false,  // TODO: 从相关表查询
            isCrossTenant = entity.isCrossTenant,
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null,
            approvalNotes = null,
            createdAt = entity.createdAt ?: java.time.OffsetDateTime.now(),
            updatedAt = entity.updatedAt ?: java.time.OffsetDateTime.now()
        )
    }

    private fun findApplicationByIdentifier(id: String): ApplicationEntity? {
        if (id.isBlank()) {
            return null
        }
        return applicationStore.findAppByUuidOrId(id)
    }

    /**
     * 租户未软删应用计数（integration-scenarios 029：配额统计口径，deleted_at IS NULL）。
     */
    override fun countActiveApplicationsByTenant(tenantId: Long): Int =
        applicationStore.countActiveApplicationsByTenant(tenantId)
}
