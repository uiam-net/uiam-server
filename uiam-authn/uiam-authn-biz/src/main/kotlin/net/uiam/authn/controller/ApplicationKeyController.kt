package net.uiam.authn.controller

import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.impl.ApplicationKeyRotationService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*

/**
 * 应用密钥管理 Controller
 *
 * 提供应用密钥对的查询和管理功能
 *
 * @author UIAM Team
 * @since 2026-03-28
 */
@Tag(name = "应用密钥管理", description = "查询和管理应用的RSA密钥对")
@RestController
@RequestMapping("/admv1/applications")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
class ApplicationKeyController(
    private val applicationAdminService: IApplicationAdminService,
    private val applicationKeyService: IApplicationKeyService,
    private val internalService: IApplicationKeyInternalService,
    private val keyRotationService: ApplicationKeyRotationService
) {

    private val logger = LoggerFactory.getLogger(ApplicationKeyController::class.java)

    /**
     * 取调用方租户可见的应用内部 id；不存在与属于其他租户对外同为 404 `client_not_found`
     * （与 [OAuth2ManagementController] 同口径，不泄露他租户应用的存在性）。
     */
    private fun resolveAppInternalId(id: String): Long {
        val application = applicationAdminService.getApplication(id)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")

        val tenantId = UserContext.requireTenantId()
        if (application.internalTenantId != null && application.internalTenantId != tenantId) {
            throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $id")
        }

        return application.internalId
            ?: throw IllegalArgumentException("Application internal ID not available: $id")
    }

    @Operation(summary = "查询应用密钥列表", description = "查询应用的所有可见密钥（ACTIVE, PASSIVE, FUTURE）")
    @GetMapping("/{id}/keys")
    fun getApplicationKeys(@PathVariable("id") id: String): Map<String, Any> {
        logger.info("查询应用密钥列表: appId={}", id)
        val appId = resolveAppInternalId(id)
        val keys = applicationKeyService.findVisibleKeys(appId)

        logger.info("应用 {} 共有 {} 个可见密钥", id, keys.size)

        return mapOf(
            "total" to keys.size,
            "records" to keys.map { key ->
                mapOf(
                    "id" to key.id,
                    "kid" to key.kid,
                    "algorithm" to key.algorithm,
                    "useStatus" to key.useStatus,
                    "keyType" to key.keyType,
                    "priority" to key.priority,
                    "createdAt" to key.createdAt,
                    "activatedAt" to key.activatedAt,
                    "retiredAt" to key.retiredAt
                )
            }
        )
    }

    @Operation(summary = "查询当前激活密钥", description = "查询应用当前正在使用的激活密钥")
    @GetMapping("/{id}/active-key")
    fun getActiveKey(@PathVariable("id") id: String): Map<String, Any?> {
        logger.info("查询应用激活密钥: appId={}", id)
        val appId = resolveAppInternalId(id)

        val key = applicationKeyService.findActiveKey(appId)

        if (key == null) {
            return mapOf(
                "hasKey" to false,
                "message" to "应用没有激活密钥",
                "applicationId" to id
            )
        }

        return mapOf(
            "hasKey" to true,
            "id" to key.id,
            "kid" to key.kid,
            "algorithm" to key.algorithm,
            "useStatus" to key.useStatus,
            "keyType" to key.keyType,
            "priority" to key.priority,
            "createdAt" to key.createdAt,
            "activatedAt" to key.activatedAt,
            "retiredAt" to key.retiredAt
        )
    }

    @Operation(summary = "手动轮换密钥", description = "为应用生成新的密钥对（真实 RSA-2048 + 自检，旧 key 转 PASSIVE 保留 25h 宽限）")
    @PostMapping("/{id}/keys/rotate")
    @RequiresPermission(value = ["tenant:application:reset_secret"])
    fun rotateKey(@PathVariable("id") id: String): Map<String, Any?> {
        logger.info("手动轮换应用密钥: appId={}", id)
        val appId = resolveAppInternalId(id)

        return try {
            // 与定时任务同一套原子动作（真实密钥 + 新钥自检 + 旧 key 降级 + 缓存失效）；
            // 此前直接 generateInitialKey 会留下双 ACTIVE 行，签名密钥不确定
            val newKey = keyRotationService.rotateNow(appId)
                ?: throw IllegalStateException("Rotation produced no active key: appId=$id")

            logger.info("应用密钥轮换成功: appId={}, kid={}", id, newKey.kid)

            mapOf(
                "success" to true,
                "message" to "密钥轮换成功",
                "applicationId" to id,
                "newKeyId" to newKey.id,
                "newKeyKid" to newKey.kid,
                "algorithm" to newKey.algorithm,
                "useStatus" to newKey.useStatus
            )
        } catch (e: Exception) {
            logger.error("应用密钥轮换失败: appId={}, error={}", id, e.message, e)

            mapOf(
                "success" to false,
                "message" to "密钥轮换失败: ${e.message}",
                "applicationId" to id
            )
        }
    }
}