package net.uiam.server

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.runApplication
import org.springframework.scheduling.annotation.EnableScheduling
import net.uiam.core.config.EmbeddedModeProperties

/**
 * UIAM Server 启动类
 *
 * Universal Identity and Access Management Server
 * 通用认证授权管理服务器
 *
 * @author UIAM Team
 */
@SpringBootApplication(
    scanBasePackages = ["net.uiam", "tech.zhenbei.unilibs"]
)
@EnableConfigurationProperties(EmbeddedModeProperties::class)
@EnableScheduling
class UiamServerApplication

fun main(args: Array<String>) {
    runApplication<UiamServerApplication>(*args)
}
