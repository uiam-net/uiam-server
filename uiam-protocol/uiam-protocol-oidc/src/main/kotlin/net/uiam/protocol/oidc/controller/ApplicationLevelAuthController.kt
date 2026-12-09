package net.uiam.protocol.oidc.controller

import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag

/**
 * 应用级认证控制器
 *
 * @Deprecated V2.0: 此控制器使用了已废弃的 User 模型，需要迁移到新的三层身份架构
 * TODO: 重写此控制器使用 Identity + Membership + Credential 模型
 *
 * 提供严格隔离的应用级认证端点，每个应用使用专属密钥签名 Token
 *
 * 端点列表：
 * - POST /v1/authn/{app}/token - Token 端点
 * - GET /v1/authn/{app}/authorize - 授权端点
 * - POST /v1/authn/{app}/logout - 登出端点
 * - POST /v1/authn/{app}/revoke - 撤销端点
 * - POST /v1/authn/{app}/introspect - 内省端点
 *
 * @author UIAM Team
 */
@Deprecated(message = "此控制器使用了已废弃的 User 模型，需要迁移到新的三层身份架构")
@Tag(name = "🔐 应用级认证", description = "应用级认证端点（严格隔离，专属密钥）")
@RestController
@RequestMapping("/v1/authn/{app}")
class ApplicationLevelAuthController {

    private val logger = org.slf4j.LoggerFactory.getLogger(ApplicationLevelAuthController::class.java)

    /**
     * 应用级 Token 端点（已废弃）
     */
    @Operation(summary = "Token 端点", description = "已废弃：正在迁移到新的身份模型")
    @PostMapping("/token")
    fun tokenEndpoint(
        @PathVariable app: String,
        @RequestParam params: Map<String, String>
    ): ResponseEntity<Map<String, Any>> {
        logger.warn("应用级 Token 端点被调用（app={}）但功能已废弃", app)
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED)
            .body(mapOf(
                "error" to "not_implemented",
                "error_description" to "此端点正在迁移到新的身份模型，请使用系统默认端点 /v1/login"
            ))
    }

    /**
     * 授权端点（已废弃）
     */
    @Operation(summary = "授权端点", description = "已废弃：正在迁移到新的身份模型")
    @GetMapping("/authorize")
    fun authorizeEndpoint(
        @PathVariable app: String,
        @RequestParam params: Map<String, String>
    ): ResponseEntity<Map<String, Any>> {
        logger.warn("应用级授权端点被调用（app={}）但功能已废弃", app)
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED)
            .body(mapOf(
                "error" to "not_implemented",
                "error_description" to "此端点正在迁移到新的身份模型"
            ))
    }

    /**
     * 登出端点（已废弃）
     */
    @Operation(summary = "登出端点", description = "已废弃：正在迁移到新的身份模型")
    @PostMapping("/logout")
    fun logoutEndpoint(
        @PathVariable app: String,
        @RequestBody body: Map<String, Any>
    ): ResponseEntity<Map<String, Any>> {
        logger.warn("应用级登出端点被调用（app={}）但功能已废弃", app)
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED)
            .body(mapOf(
                "error" to "not_implemented",
                "error_description" to "此端点正在迁移到新的身份模型"
            ))
    }

    /**
     * 撤销端点（已废弃）
     */
    @Operation(summary = "撤销端点", description = "已废弃：正在迁移到新的身份模型")
    @PostMapping("/revoke")
    fun revokeEndpoint(
        @PathVariable app: String,
        @RequestBody body: Map<String, Any>
    ): ResponseEntity<Map<String, Any>> {
        logger.warn("应用级撤销端点被调用（app={}）但功能已废弃", app)
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED)
            .body(mapOf(
                "error" to "not_implemented",
                "error_description" to "此端点正在迁移到新的身份模型"
            ))
    }

    /**
     * 内省端点（已废弃）
     */
    @Operation(summary = "内省端点", description = "已废弃：正在迁移到新的身份模型")
    @PostMapping("/introspect")
    fun introspectEndpoint(
        @PathVariable app: String,
        @RequestBody body: Map<String, Any>
    ): ResponseEntity<Map<String, Any>> {
        logger.warn("应用级内省端点被调用（app={}）但功能已废弃", app)
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED)
            .body(mapOf(
                "error" to "not_implemented",
                "error_description" to "此端点正在迁移到新的身份模型"
            ))
    }
}
