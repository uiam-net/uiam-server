package net.uiam.server.controller

import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * 健康检查控制器
 *
 * @author UIAM Team
 */
@Tag(name = "💚 系统监控", description = "健康检查、服务状态监控")
@RestController
@RequestMapping("/v1")
class HealthController {

    @GetMapping("/")
    fun index(): IndexInfo {
        return IndexInfo(
            service = "UIAM Server",
            status = "running",
            message = "Universal Identity and Access Management Server"
        )
    }

    @GetMapping("/health")
    fun health(): HealthStatus {
        return HealthStatus(
            status = "UP",
            service = "UIAM Server"
        )
    }

    // ========== 响应数据类 ==========

    data class IndexInfo(
        val service: String,
        val status: String,
        val message: String
    )

    data class HealthStatus(
        val status: String,
        val service: String
    )
}
