package net.uiam.authn.controller

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import net.uiam.authn.domain.enums.AppProtocol
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationRolesReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.protocol.header.service.HeaderLaunchConfig
import net.uiam.protocol.header.service.Oauth2ProxyConfigGenerator
import net.uiam.protocol.oidc.config.OAuth2Properties
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*


/**
 * 租户管理员 - 应用管理控制器
 *
 * 提供租户管理员管理本租户 OAuth2/OIDC 应用的 API：
 * - 创建应用（OAuth2 客户端注册）
 * - 查询应用列表
 * - 更新应用
 * - 重置应用密钥
 * - 删除应用
 * - 查询应用 Token
 * - 生成 HEADER 应用的 oauth2-proxy 配置片段（final review Fix B）
 *
 * 路径前缀：/admv1/applications
 *
 * 注意：Application = OAuth2 Client，是同一个数据实体
 *
 * @author UIAM Team
 */
@Tag(name = "🔌 应用管理", description = "租户管理员应用 CRUD、密钥管理")
@RestController
@RequestMapping("/admv1/applications")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
open class OAuth2ManagementController(
    private val applicationAdminService: IApplicationAdminService,
    private val applicationKeyService: IApplicationKeyService,
    private val internalService: IApplicationKeyInternalService,
    private val roleService: IRoleService,
    private val applicationSecretService: net.uiam.authn.service.impl.ApplicationSecretService,
    private val applicationStore: ApplicationRepository,
    private val oauth2Properties: OAuth2Properties,
    /** ObjectProvider 容忍 Header 协议 off-switch（uiam.protocol.header.enabled=false 生成器 bean 缺席）。 */
    private val oauth2ProxyConfigGeneratorProvider: ObjectProvider<Oauth2ProxyConfigGenerator>
) {

    private companion object {
        /** 占位提示：明文 client_secret 仅创建/轮换时返回一次，此处以占位符提醒管理员回填。 */
        private const val CLIENT_SECRET_PLACEHOLDER = "<粘贴创建应用时保存的 client_secret>"

        /** 占位提示：cookie secret 由部署侧 openssl rand -base64 32 生成保管，UIAM 不落库。 */
        private const val COOKIE_SECRET_PLACEHOLDER = "<openssl rand -base64 32 生成>"
    }

    /**
     * 取调用方租户可见的应用；不存在与属于其他租户对外同为 404 `client_not_found`
     * （不泄露他租户应用的存在性）。须经 [throwError] 出业务异常——裸 IllegalArgumentException
     * 不在统一错误出口的映射内，会落入 500。
     */
    private fun requireOwnedApplication(id: String): ApplicationResp {
        val tenantId = UserContext.requireTenantId()
        val application = applicationAdminService.getApplication(id)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")

        if (application.internalTenantId != null && application.internalTenantId != tenantId) {
            throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")
        }

        return application
    }

    /**
     * 创建应用（前端应用管理页专用）。
     *
     * 返回一次性密钥响应：明文 client_secret 仅本次返回，之后只存 {bcrypt} 哈希。
     */
    @Operation(summary = "创建应用", description = "创建新的应用（OAuth2客户端）；client_secret 明文仅本次响应返回一次")
    @PostMapping
    @RequiresPermission(value = ["tenant:application:create"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "应用管理",
        description = "创建应用 #{request.name}",
        targetType = "Application",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true,
        sensitiveFields = ["client_secret", "clientSecret", "secret"]
    )
    fun createApplication(@RequestBody request: ApplicationCreateReq): ApplicationSecretResp {
        // 从上下文获取租户 ID
        val tenantId = UserContext.requireTenantId().toString()
        return applicationAdminService.createApplication(tenantId, request)
    }

    /**
     * 查询应用详情
     */
    @Operation(summary = "查询应用详情", description = "根据应用 ID 查询应用详细信息")
    @GetMapping("/{id}")
    fun getApplication(@PathVariable("id") id: String): ApplicationResp {
        return requireOwnedApplication(id)
    }

    /**
     * 生成应用的 oauth2-proxy 配置片段（final review Fix B）
     *
     * 仅 HEADER 协议应用（oauth2-proxy 反代消费形态）。返回 text/plain YAML 片段，可直接粘贴；
     * issuer 与 SAS 授权服务同源（`uiam.oauth2.issuer-url`），client_secret/cookie_secret 为
     * 占位提示，由管理员回填后部署。
     */
    @Operation(
        summary = "生成 oauth2-proxy 配置",
        description = "为 HEADER 协议应用生成可直接粘贴的 oauth2-proxy YAML 配置片段（text/plain）；" +
            "client_secret/cookie_secret 为占位符，需替换为真实值"
    )
    @GetMapping(value = ["/{id}/oauth2-proxy-config"], produces = [MediaType.TEXT_PLAIN_VALUE])
    fun oauth2ProxyConfig(@PathVariable("id") id: String): String {
        requireOwnedApplication(id)
        val app = applicationStore.findAppByUuidOrId(id)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: $id")
        throwError(
            should = AppProtocol.fromCode(app.protocol) != AppProtocol.HEADER,
            errorCode = ErrorCodeEnum.INVALID_PARAMETER,
            "仅 HEADER 协议应用支持 oauth2-proxy 配置生成"
        )
        val generator = oauth2ProxyConfigGeneratorProvider.ifAvailable
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "Header 协议未启用，无法生成 oauth2-proxy 配置")
        return generator.generate(
            HeaderLaunchConfig(
                issuer = oauth2Properties.issuerUrl,
                clientId = app.clientId.orEmpty(),
                clientSecret = CLIENT_SECRET_PLACEHOLDER,
                cookieSecret = COOKIE_SECRET_PLACEHOLDER
            )
        )
    }

    /**
     * 查询应用列表（分页）
     */
    @Operation(
        summary = "查询应用列表",
        description = "获取应用列表（分页）。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "current 为兼容旧分页参数，与标准参数合并而非互斥"
    )
    @GetMapping
    fun listApplications(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) current: Long?,
        @RequestParam(required = false) tag: String?
    ): PageResult<ApplicationResp> {
        val tenantId = UserContext.requireTenantId()
        return applicationAdminService.pageApplicationsByFilter(
            tenantId = tenantId,
            filter = filter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: current),
            pageSize = PageRequests.clampSize(size),
            tag = tag
        )
    }

    /**
     * 更新应用
     */
    @Operation(summary = "更新应用", description = "更新应用信息")
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:application:update"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "应用管理",
        description = "更新应用",
        targetType = "Application",
        targetId = "#id",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true,
        sensitiveFields = ["client_secret", "clientSecret", "secret"]
    )
    fun updateApplication(
        @PathVariable("id") id: String,
        @RequestBody request: ApplicationUpdateReq
    ): ApplicationResp {
        requireOwnedApplication(id)

        return applicationAdminService.updateApplication(id, request)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")
    }

    /**
     * 重置应用密钥
     */
    @Operation(summary = "重置应用密钥", description = "重置应用的 client_secret；新明文仅本次响应返回一次，旧 secret 立即失效")
    @PostMapping("/{id}/reset-secret")
    @RequiresPermission(value = ["tenant:application:reset_secret"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.SECRET_RESET,
        module = "应用管理",
        description = "重置应用 client_secret（旧密钥立即失效）",
        targetType = "Application",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["client_secret", "clientSecret", "secret"]
    )
    fun resetSecret(@PathVariable("id") id: String): ApplicationSecretResp {
        requireOwnedApplication(id)

        return applicationAdminService.resetSecret(id)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")
    }

    /**
     * 查询应用（Service Account）的角色列表
     */
    @Operation(summary = "查询应用角色", description = "列出该应用 Service Account 的有效角色（仅 SERVICE 应用有 SA，其余返回空列表）")
    @GetMapping("/{id}/roles")
    fun getApplicationRoles(@PathVariable("id") id: String): PageResult<RoleResp> {
        requireOwnedApplication(id)

        val saMembershipId = applicationAdminService.findServiceAccountMembershipId(id)
            ?: return emptyList<RoleResp>().toPageAll()

        return (roleService.getRolesByUser(saMembershipId)).toPageAll()
    }

    /**
     * 替换应用（Service Account）的角色集合
     */
    @Operation(summary = "替换应用角色", description = "全量替换该应用 Service Account 的直接角色（role_ids 为角色 uuid；空数组清空），下一次 M2M 请求即时生效")
    @PutMapping("/{id}/roles")
    @RequiresPermission(value = ["tenant:application:update"])
    fun replaceApplicationRoles(
        @PathVariable("id") id: String,
        @RequestBody request: ApplicationRolesReq
    ): PageResult<RoleResp> {
        requireOwnedApplication(id)

        val saMembershipId = applicationAdminService.findServiceAccountMembershipId(id)
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Application has no service account (only SERVICE apps do): $id")

        val operatorId = UserContext.requireUserId()
        roleService.replaceMachineRoles(saMembershipId, request.roleIds, operatorId)

        return (roleService.getRolesByUser(saMembershipId)).toPageAll()
    }

    /**
     * 查询应用 Token 列表
     */
    @Operation(summary = "查询应用Token", description = "查询应用的活跃 Token 列表")
    @GetMapping("/{id}/tokens")
    fun listTokens(@PathVariable("id") id: String): Map<String, Any> {
        val existing = requireOwnedApplication(id)

        val tokens = applicationAdminService.listTokens(id)
        return mapOf(
            "records" to tokens,
            "total" to tokens.size,
            "debug" to mapOf(
                "appId" to id,
                "clientId" to existing.clientId,
                "appName" to existing.name
            )
        )
    }

    /**
     * 吊销应用全部 token（integration-scenarios 036）
     *
     * DELETE /admv1/applications/{id}/tokens
     */
    @Operation(summary = "吊销应用全部令牌", description = "删除该应用全部授权记录并拉黑全部 jti：存量 access token 立即 401、refresh 立即失效")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}/tokens")
    @RequiresPermission(value = ["tenant:application:token:revoke"])
    fun revokeAllTokens(@PathVariable("id") id: String) {
        requireOwnedApplication(id)
        val revoked = applicationAdminService.revokeAllTokens(id)
    }

    /**
     * 停用应用（integration-scenarios 024）
     *
     * POST /admv1/applications/{id}/suspend
     */
    @Operation(summary = "停用应用", description = "status → 0 并吊销全部令牌：换新 token 401、存量 token 立即 401、introspection active:false")
    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["tenant:application:update"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.DISABLE,
        module = "应用管理",
        description = "停用应用并吊销全部令牌",
        targetType = "Application",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false
    )
    fun suspendApplication(@PathVariable("id") id: String): ApplicationResp {
        requireOwnedApplication(id)
        return applicationAdminService.suspendApplication(id)
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在"
            )
    }

    /**
     * 重新启用应用（integration-scenarios 024）
     *
     * POST /admv1/applications/{id}/activate
     */
    @Operation(summary = "启用应用", description = "status → 1，恢复 client_credentials/授权码流换 token 能力")
    @PostMapping("/{id}/activate")
    @RequiresPermission(value = ["tenant:application:update"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.ENABLE,
        module = "应用管理",
        description = "重新启用应用",
        targetType = "Application",
        targetId = "#id",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = false
    )
    fun activateApplication(@PathVariable("id") id: String): ApplicationResp {
        requireOwnedApplication(id)
        return applicationAdminService.activateApplication(id)
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在"
            )
    }

    /**
     * 为应用生成密钥对（手动触发）
     *
     * POST /admv1/applications/{id}/generate-key
     */
    @Operation(summary = "生成应用密钥对", description = "为应用生成RSA密钥对（用于JWT签名）")
    @PostMapping("/{id}/generate-key")
    @RequiresPermission(value = ["tenant:application:reset_secret"])
    fun generateKey(@PathVariable("id") id: String): Map<String, Any?> {
        val existing = requireOwnedApplication(id)
        val internalAppId = existing.internalId
            ?: throw IllegalArgumentException("Application internal ID not available: $id")

        // 检查是否已有密钥
        val hasKey = applicationKeyService.findActiveKey(internalAppId) != null

        val key = if (!hasKey) {
            try {
                internalService.generateInitialKey(internalAppId)
            } catch (e: Exception) {
                return mapOf(
                    "success" to false,
                    "message" to "密钥对生成失败: ${e.message}",
                    "applicationId" to id,
                    "clientId" to existing.clientId
                )
            }
        } else {
            null
        }

        return mapOf(
            "success" to true,
            "message" to if (key != null) "密钥对生成成功" else "应用已有密钥",
            "applicationId" to id,
            "clientId" to existing.clientId,
            "hasKey" to (key != null || hasKey),
            "keyId" to key?.id
        )
    }

    /**
     * 检查应用是否有密钥
     *
     * GET /admv1/applications/{id}/has-key
     */
    @Operation(summary = "检查应用密钥", description = "检查应用是否有可用的密钥对")
    @GetMapping("/{id}/has-key")
    fun hasKey(@PathVariable("id") id: String): Map<String, Any?> {
        val existing = requireOwnedApplication(id)
        val internalAppId = existing.internalId
            ?: throw IllegalArgumentException("Application internal ID not available: $id")

        val key = applicationKeyService.findActiveKey(internalAppId)

        return mapOf(
            "hasKey" to (key != null),
            "applicationId" to id,
            "clientId" to existing.clientId,
            "message" to if (key != null) "应用有可用密钥" else "应用没有可用密钥，需要生成",
            "keyId" to key?.id,
            "algorithm" to key?.algorithm,
            "useStatus" to key?.useStatus
        )
    }

    /**
     * 上传应用公钥 JWK Set（integration-scenarios 025）
     *
     * PUT /admv1/applications/{id}/jwks —— 全量替换语义；仅公钥材料，
     * 支持多 kid（轮换窗口：新旧公钥并存，均可通过 client_assertion 认证）
     */
    @Operation(
        summary = "上传应用公钥 JWK Set",
        description = "private_key_jwt 客户端认证：登记应用公钥（仅公钥材料，私钥字段直接拒绝）；全量替换语义，多 kid 支持"
    )
    @PutMapping("/{id}/jwks")
    @RequiresPermission(value = ["tenant:application:update"])
    fun uploadJwks(
        @PathVariable("id") id: String,
        @RequestBody request: net.uiam.authn.domain.req.ApplicationJwksReq
    ): Map<String, Any> {
        requireOwnedApplication(id)
        return mapOf("kids" to applicationAdminService.uploadJwks(id, request.keys))
    }

    /**
     * 查看应用公钥 JWK Set（025）
     *
     * GET /admv1/applications/{id}/jwks
     */
    @Operation(summary = "查看应用公钥 JWK Set", description = "回显登记的公钥（无私钥材料；未登记返回空 keys）")
    @GetMapping("/{id}/jwks")
    fun getJwks(@PathVariable("id") id: String): Map<String, Any> {
        requireOwnedApplication(id)
        return mapOf("keys" to applicationAdminService.getJwks(id))
    }

    /**
     * 按 kid 删除单个公钥（025，轮换收尾）
     *
     * DELETE /admv1/applications/{id}/jwks/{kid}
     */
    @Operation(summary = "删除单个公钥", description = "按 kid 删除公钥；至少须保留一个（删最后一个会使 private_key_jwt 应用无法认证）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}/jwks/{kid}")
    @RequiresPermission(value = ["tenant:application:update"])
    fun deleteJwk(
        @PathVariable("id") id: String,
        @PathVariable("kid") kid: String
    ): Map<String, Any> {
        requireOwnedApplication(id)
        return mapOf("kids" to applicationAdminService.deleteJwk(id, kid))
    }

    // ========== client_secret 双密钥轮换（integration-scenarios 023） ==========

    /**
     * 轮换 client_secret（023）
     *
     * POST /admv1/applications/{id}/secrets/rotate
     */
    @Operation(
        summary = "轮换 client_secret",
        description = "生成新 secret（明文仅本次返回，022 规则）；旧 secret 进入宽限窗口并行可用，到期自动失效"
    )
    @PostMapping("/{id}/secrets/rotate")
    @RequiresPermission(value = ["tenant:application:reset_secret"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.SECRET_ROTATE,
        module = "应用管理",
        description = "轮换 client_secret（旧密钥进入宽限窗口）",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["client_secret", "clientSecret"]
    )
    fun rotateSecret(
        @PathVariable("id") id: String,
        @RequestBody(required = false) request: net.uiam.authn.domain.req.ApplicationSecretRotateReq?
    ): net.uiam.authn.domain.resp.ApplicationSecretRotateResp {
        requireOwnedApplication(id)
        return applicationSecretService.rotateSecret(id, request ?: net.uiam.authn.domain.req.ApplicationSecretRotateReq())
    }

    /**
     * 密钥元数据列表（023）
     *
     * GET /admv1/applications/{id}/secrets
     */
    @Operation(summary = "密钥元数据列表", description = "当前生效密钥 + 宽限历史（仅元数据，无明文）")
    @GetMapping("/{id}/secrets")
    fun listSecrets(@PathVariable("id") id: String): PageResult<net.uiam.authn.domain.resp.ApplicationSecretMetaResp> {
        requireOwnedApplication(id)
        return (applicationSecretService.listSecrets(id)).toPageAll()
    }

    /**
     * 提前吊销宽限密钥（023）
     *
     * DELETE /admv1/applications/{id}/secrets/{secretId}
     */
    @Operation(summary = "吊销宽限密钥", description = "提前作废旧 secret（立即 401）；当前生效密钥不可经此吊销")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}/secrets/{secretId}")
    @RequiresPermission(value = ["tenant:application:reset_secret"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.SECRET_REVOKE,
        module = "应用管理",
        description = "提前吊销宽限期 client_secret",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false
    )
    fun revokeSecret(
        @PathVariable("id") id: String,
        @PathVariable("secretId") secretId: String
    ) {
        requireOwnedApplication(id)
        applicationSecretService.revokeSecret(id, secretId)
    }

    /**
     * 删除应用
     */
    @Operation(summary = "删除应用", description = "删除指定的应用")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:application:delete"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.DELETE,
        module = "应用管理",
        description = "删除应用",
        targetType = "Application",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false
    )
    fun deleteApplication(@PathVariable("id") id: String) {
        requireOwnedApplication(id)

        val deleted = applicationAdminService.deleteApplication(id)
        if (!deleted) {
            throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")
        }
    }

}
