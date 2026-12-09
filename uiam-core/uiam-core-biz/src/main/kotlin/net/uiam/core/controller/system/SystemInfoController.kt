package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import java.net.NetworkInterface
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.core.controller.BaseController
import java.lang.management.ManagementFactory
import java.net.InetAddress
import java.text.SimpleDateFormat
import java.util.*

/**
 * 系统信息 Controller
 *
 * 提供系统运行状态和配置信息
 *
 * @author UIAM Team
 */
@Tag(name = "📊 系统信息", description = "查询系统运行状态和配置信息")
@RestController
@RequestMapping("/sysv1")
class SystemInfoController : BaseController() {

    private val logger = LoggerFactory.getLogger(SystemInfoController::class.java)

    /**
     * 获取系统信息
     *
     * GET /sysv1/system-info
     *
     * @return 系统信息
     */
    @Operation(summary = "获取系统信息", description = "获取应用、运行时、操作系统、内存和服务器信息")
    @GetMapping("/system-info")
    fun getSystemInfo(): SystemInfoResp {
        logger.debug("获取系统信息")
        return buildSystemInfo()
    }

    /**
     * 构建系统信息
     */
    private fun buildSystemInfo(): SystemInfoResp {
        val runtime = Runtime.getRuntime()
        val osBean = ManagementFactory.getOperatingSystemMXBean()
        val runtimeBean = ManagementFactory.getRuntimeMXBean()

        // 应用信息
        val application = ApplicationInfo(
            name = "UIAM Server",
            version = getApplicationVersion(),
            buildTime = getBuildTime(),
            environment = getEnvironment()
        )

        // 运行时信息
        val jvmInfo = JVMInfo(
            javaVersion = System.getProperty("java.version"),
            jvmVersion = System.getProperty("java.vm.version"),
            javaHome = System.getProperty("java.home"),
            uptime = runtimeBean.uptime,
            startTime = Date(runtimeBean.startTime)
        )

        // 操作系统信息
        val osInfo = OSInfo(
            name = osBean.name,
            version = System.getProperty("os.version"),
            arch = osBean.arch,
            processors = osBean.availableProcessors
        )

        // 内存信息
        val memoryInfo = MemoryInfo(
            totalMemory = bytesToMB(runtime.totalMemory()),
            freeMemory = bytesToMB(runtime.freeMemory()),
            maxMemory = bytesToMB(runtime.maxMemory()),
            usedMemory = bytesToMB(runtime.totalMemory() - runtime.freeMemory())
        )

        // 服务器信息
        val serverInfo = ServerInfo(
            hostname = getHostname(),
            ipAddresses = getIPAddresses(),
            port = getServerPort()
        )

        return SystemInfoResp(
            application = application,
            jvm = jvmInfo,
            os = osInfo,
            memory = memoryInfo,
            server = serverInfo
        )
    }

    /**
     * 获取应用版本
     */
    private fun getApplicationVersion(): String {
        return try {
            val manifest = javaClass.classLoader.getResourceAsStream("META-INF/MANIFEST.MF")
            if (manifest != null) {
                val props = Properties()
                props.load(manifest)
                props.getProperty("Implementation-Version", "1.0.0-SNAPSHOT")
            } else {
                "1.0.0-SNAPSHOT"
            }
        } catch (e: Exception) {
            logger.debug("读取应用版本失败", e)
            "1.0.0-SNAPSHOT"
        }
    }

    /**
     * 获取构建时间
     */
    private fun getBuildTime(): String {
        return try {
            val manifest = javaClass.classLoader.getResourceAsStream("META-INF/MANIFEST.MF")
            if (manifest != null) {
                val props = Properties()
                props.load(manifest)
                val buildTime = props.getProperty("Build-Time")
                if (buildTime != null) {
                    buildTime
                } else {
                    SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(Date())
                }
            } else {
                SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(Date())
            }
        } catch (e: Exception) {
            logger.debug("读取构建时间失败", e)
            SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(Date())
        }
    }

    /**
     * 获取运行环境
     */
    private fun getEnvironment(): String {
        val env = System.getProperty("spring.profiles.active")
        return if (env.isNullOrBlank()) "dev" else env
    }

    /**
     * 获取主机名
     */
    private fun getHostname(): String {
        return try {
            InetAddress.getLocalHost().hostName
        } catch (e: Exception) {
            logger.debug("获取主机名失败", e)
            "localhost"
        }
    }

    /**
     * 获取 IP 地址列表
     */
    private fun getIPAddresses(): List<String> {
        return try {
            val addresses = mutableListOf<String>()
            val localHost = InetAddress.getLocalHost()
            addresses.add(localHost.hostAddress)
            
            // 获取所有网络接口的 IP 地址
            val networkInterfaces = NetworkInterface.getNetworkInterfaces()
            networkInterfaces?.toList()?.forEach { ni ->
                ni.inetAddresses.toList().forEach { addr ->
                    val hostAddress = addr.hostAddress
                    if (hostAddress != null && hostAddress.indexOf(':') < 0) {
                        addresses.add(hostAddress)
                    }
                }
            }
            
            addresses.distinct()
        } catch (e: Exception) {
            logger.debug("获取 IP 地址失败", e)
            listOf("127.0.0.1")
        }
    }

    /**
     * 获取服务器端口
     */
    private fun getServerPort(): Int {
        return try {
            System.getProperty("server.port")?.toInt() ?: 8081
        } catch (e: Exception) {
            8081
        }
    }

    /**
     * 字节转 MB
     */
    private fun bytesToMB(bytes: Long): Long {
        return bytes / (1024 * 1024)
    }
}

// ========== 响应对象 ==========

/**
 * 系统信息响应
 */
data class SystemInfoResp(
    val application: ApplicationInfo,
    val jvm: JVMInfo,
    val os: OSInfo,
    val memory: MemoryInfo,
    val server: ServerInfo
)

/**
 * 应用信息
 */
data class ApplicationInfo(
    val name: String,
    val version: String,
    val buildTime: String,
    val environment: String
)

/**
 * JVM 信息
 */
data class JVMInfo(
    val javaVersion: String,
    val jvmVersion: String,
    val javaHome: String,
    val uptime: Long,        // 运行时长（毫秒）
    val startTime: Date       // 启动时间
)

/**
 * 操作系统信息
 */
data class OSInfo(
    val name: String,
    val version: String,
    val arch: String,
    val processors: Int
)

/**
 * 内存信息
 */
data class MemoryInfo(
    val totalMemory: Long,    // 总内存（MB）
    val freeMemory: Long,     // 空闲内存（MB）
    val maxMemory: Long,      // 最大内存（MB）
    val usedMemory: Long      // 已用内存（MB）
)

/**
 * 服务器信息
 */
data class ServerInfo(
    val hostname: String,
    val ipAddresses: List<String>,
    val port: Int
)
