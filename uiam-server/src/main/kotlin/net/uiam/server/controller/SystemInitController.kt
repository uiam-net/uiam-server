package net.uiam.server.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.server.service.SystemInitService
import net.uiam.server.domain.req.SystemInitReq
import net.uiam.server.domain.resp.SystemInitStatusResp
import net.uiam.server.domain.resp.SystemInitResp
import net.uiam.core.service.system.ITenantService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.authn.repository.ApplicationRepository

/**
 * 系统初始化控制器
 *
 * 洢责系统的首次初始化和初始化状态查询
 *
 * @author UIAM Team
 * @since 2026-02-09
 */
@Tag(name = "🔧 系统初始化", description = "系统初始化相关接口")
@RestController
@RequestMapping("/sysv1/system")
class SystemInitController(
    private val systemInitService: SystemInitService,
    private val tenantService: ITenantService,
    private val applicationStore: ApplicationRepository
) {
    private val logger = org.slf4j.LoggerFactory.getLogger(SystemInitController::class.java)

    @PostMapping("/init")
    @Operation(
        summary = "系统初始化",
        description = "首次启动系统时调用，初始化系统租户、超级管理员、默认配置等。初始化完成后不能再次调用。"
    )
    fun initSystem(
        @Valid @RequestBody request: SystemInitReq
    ): SystemInitResp {
        return systemInitService.initializeSystem(request)
    }

    @GetMapping("/status")
    @Operation(
        summary = "获取系统初始化状态",
        description = "查询系统是否已完成初始化，以及初始化相关的信息"
    )
    fun getInitStatus(): SystemInitStatusResp {
        return systemInitService.getInitStatus()
    }

    @PostMapping("/cleanup-keys")
    @Operation(
        summary = "清理应用密钥表",
        description = "仅限开发环境使用，清除 authn_app_keys 表中所有密钥记录。生产环境禁止调用。"
    )
    fun cleanupApplicationKeys(): Map<String, Any> {
        logger.info("========== 开始清理 authn_app_keys 表 =========")

        // 1. 确认系统租户存在（业务失败走统一出口：404 tenant_not_found，不再 200 + 就地错误体）
        tenantService.getTenantByCode("system")
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "系统租户不存在")

        // 2. 查询 authn_app_keys 表中的所有密钥记录
        // 外层 try/catch 已移除：非预期异常原样冒泡到统一出口（500 internal，不泄漏内部文案）
        val existingKeys = applicationStore.listAllKeys()
        logger.info("查询到 ${existingKeys.size} 条密钥记录")

        // 3. 删除所有密钥记录（内层 try/catch 保留：单条删除失败只记日志并继续，dev 工具尽力清理语义）
        var deletedCount = 0
        if (existingKeys.isNotEmpty()) {
            existingKeys.forEach { key ->
                try {
                    key.id?.let { applicationStore.hardDeleteKey(it) }
                    deletedCount++
                    logger.debug("  已删除密钥: id={}, kid={}", key.id, key.kid)
                } catch (e: Exception) {
                    logger.warn("  删除密钥失败: id={}, error={}", key.id, e.message)
                }
            }
            logger.info("✅ 已删除 $deletedCount 条密钥记录")
        } else {
            logger.info("✅ 没有需要清理的密钥记录")
        }

        logger.info("========== 清理完成 =========")

        return mapOf(
            "deletedCount" to deletedCount,
            "message" to "已清理 ${deletedCount} 条密钥记录"
        )
    }

    @PostMapping("/reset")
    @Operation(
        summary = "重置系统初始化（危险操作）",
        description = "仅限开发环境使用，清除所有系统数据重新初始化。生产环境禁止调用。"
    )
    fun resetSystem(
        @Valid @RequestBody request: SystemInitReq
    ): SystemInitResp {
        return systemInitService.resetSystemInitialization(request)
    }
}
