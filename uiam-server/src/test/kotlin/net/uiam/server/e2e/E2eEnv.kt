package net.uiam.server.e2e

import org.springframework.test.context.DynamicPropertyRegistry

/**
 * E2E 套件环境变量读取与 Spring 动态属性覆写。
 *
 * 所有环境属性按需读取（getter），保证纯单测在不设环境变量时可调用纯函数。
 */
object E2eEnv {

    private const val TEST_MASTER_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private const val TEST_BLIND_INDEX_KEY = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="

    val jdbcUrl: String
        get() = System.getenv("UIAM_E2E_JDBC_URL")?.takeIf { it.isNotBlank() }
            ?: error("UIAM_E2E_JDBC_URL 未设置")

    val dbUser: String
        get() = System.getenv("UIAM_E2E_DB_USER")?.takeIf { it.isNotBlank() }
            ?: if (jdbcUrl.startsWith("jdbc:mysql:")) "root" else "postgres"

    val dbPassword: String
        get() = System.getenv("UIAM_E2E_DB_PASSWORD") ?: ""

    val redisHost: String
        get() = System.getenv("UIAM_E2E_REDIS_HOST")?.takeIf { it.isNotBlank() } ?: "127.0.0.1"

    val redisPort: Int
        get() = System.getenv("UIAM_E2E_REDIS_PORT")?.toIntOrNull() ?: 6379

    val redisPassword: String
        get() = System.getenv("UIAM_E2E_REDIS_PASSWORD") ?: ""

    fun liquibaseSchema(url: String): String = when {
        url.startsWith("jdbc:postgresql:") -> {
            val query = url.substringAfter("?", missingDelimiterValue = "")
            val schemaParam = query.split("&")
                .firstOrNull { it.startsWith("currentSchema=") }
                ?.substringAfter("currentSchema=")
                ?.substringBefore(",")
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
            schemaParam ?: "public"
        }
        url.startsWith("jdbc:mysql:") -> {
            val withoutQuery = url.substringBefore("?")
            val dbName = withoutQuery.substringAfter("//", missingDelimiterValue = "")
                .substringAfter("/", missingDelimiterValue = "")
                .trim()
            require(dbName.isNotEmpty()) { "MySQL JDBC URL 缺少数据库名: $url" }
            dbName
        }
        else -> throw IllegalArgumentException("不支持的 JDBC URL: $url")
    }

    fun driverClassName(url: String): String = when {
        url.startsWith("jdbc:postgresql:") -> "org.postgresql.Driver"
        url.startsWith("jdbc:mysql:") -> "com.mysql.cj.jdbc.Driver"
        else -> throw IllegalArgumentException("不支持的 JDBC URL: $url")
    }

    fun register(reg: DynamicPropertyRegistry, port: Int) {
        val url = jdbcUrl
        val user = dbUser
        val password = dbPassword
        val rHost = redisHost
        val rPort = redisPort
        val rPassword = redisPassword

        reg.add("server.port") { port }
        reg.add("uiam.oauth2.issuer-url") { "http://localhost:$port" }

        reg.add("spring.datasource.url") { url }
        reg.add("spring.datasource.username") { user }
        reg.add("spring.datasource.password") { password }
        reg.add("spring.datasource.driver-class-name") { driverClassName(url) }
        reg.add("spring.liquibase.liquibase-schema") { liquibaseSchema(url) }

        reg.add("spring.data.redis.host") { rHost }
        reg.add("spring.data.redis.port") { rPort }
        reg.add("spring.data.redis.password") { rPassword }
        reg.add("spring.data.redis.database") { 0 }

        // 固定测试密钥（各 32 字节 base64，互不相同），避免依赖开发机 .env
        reg.add("uiam.crypto.master-key") { TEST_MASTER_KEY }
        reg.add("uiam.crypto.blind-index-key") { TEST_BLIND_INDEX_KEY }

        // D12：全套件共享回环地址，仅放宽按客户端 IP 计数的 flow 创建限流；按身份锁定/验证码不放宽
        reg.add("uiam.authn.flow.creation-rate-limit-per-minute") { 0 }
        // D12：同上，仅关闭按客户端 IP 的登录限流，保留按身份计数的锁定与验证码策略
        reg.add("uiam.security.login.enable-ip-rate-limit") { false }
        // 后台任务中心 reconciler 不参与 E2E 业务场景，避免轮询干扰
        reg.add("uiam.job.reconcile.enabled") { false }
        // D10：开启社交登录 JIT 自动建号，覆盖 JIT 与预绑定双路径
        reg.add("uiam.connector.jit-provisioning.enabled") { true }
    }
}
