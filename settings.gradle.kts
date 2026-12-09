rootProject.name = "uiam-server"

pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        maven {
            url = uri("https://repo.spring.io/milestone")
        }
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

dependencyResolutionManagement {
    // 配置自定义 Maven 本地仓库路径
    // 优先级: gradle.properties > XDG_DATA_HOME > MAVEN_USER_HOME > ~/.local/share/maven/repository（存在时）> ~/.m2/repository
    // GUI 应用（IDE）不加载 ~/.zshenv，XDG_DATA_HOME/MAVEN_USER_HOME 缺失时需靠探测兜底，
    // 否则 unilibs 本地构件解析失败，连带 BOM 管理的依赖版本全部为空
    val mavenLocalRepo = settings.providers.gradleProperty("maven.repo.local").orNull
        ?: System.getenv("XDG_DATA_HOME")?.let { "$it/maven/repository" }
        ?: System.getenv("MAVEN_USER_HOME")?.let { "$it/repository" }
        ?: java.nio.file.Path.of(System.getProperty("user.home"), ".local/share/maven/repository")
            .takeIf { java.nio.file.Files.isDirectory(it) }?.toString()
        ?: "${System.getProperty("user.home")}/.m2/repository"

    repositories {
        // 自定义 Maven 本地仓库 - 仅用于 unilibs 依赖
        maven {
            url = uri(mavenLocalRepo)
            content {
                includeGroup("tech.zhenbei")
            }
        }
        mavenCentral()
        maven {
            url = uri("https://repo.spring.io/milestone")
        }
        maven {
            url = uri("https://repo.spring.io/snapshot")
        }
    }
}

// Gradle 9.x 版本目录默认在根目录的 gradle/libs.versions.toml
// 确保文件存在并正确配置

// 包含所有子模块
include("uiam-core")
include("uiam-core:uiam-core-api")
include("uiam-core:uiam-core-biz")

// metadata 域：统一树引擎（taxonomy）+ 扩展属性（attribute）
include("uiam-metadata")
include("uiam-metadata:uiam-metadata-api")
include("uiam-metadata:uiam-metadata-biz")


include("uiam-audit")
include("uiam-audit:uiam-audit-api")
include("uiam-audit:uiam-audit-biz")

include("uiam-protocol")
include("uiam-protocol:uiam-protocol-core")
include("uiam-protocol:uiam-protocol-oidc")
include("uiam-protocol:uiam-protocol-header")

include("uiam-authn")
include("uiam-authn:uiam-authn-api")
include("uiam-authn:uiam-authn-biz")

include("uiam-dept")
include("uiam-dept:uiam-dept-api")
include("uiam-dept:uiam-dept-biz")

include("uiam-authz")
include("uiam-authz:uiam-authz-api")
include("uiam-authz:uiam-authz-biz")

include("uiam-agent")
include("uiam-agent:uiam-agent-api")
include("uiam-agent:uiam-agent-biz")

// job 域：任务中心（unilibs-job Quartz 引擎之上的定义正本/执行历史/手动触发/实例层）
include("uiam-job")
include("uiam-job:uiam-job-api")
include("uiam-job:uiam-job-biz")

// 桥接域：legacy ERP sidecar bridge（契约 api + 生命周期/管理端实现 biz）
include("uiam-bridge")
include("uiam-bridge:uiam-bridge-api")
include("uiam-bridge:uiam-bridge-biz")

// 网关适配器域：SPI（api）+ 注册表/端点（biz）+ 具体网关适配器（每网关一个模块，社区可贡献）
include("uiam-gateway")
include("uiam-gateway:uiam-gateway-api")
include("uiam-gateway:uiam-gateway-biz")
include("uiam-gateway:uiam-gateway-higress")

include("uiam-connector")
include("uiam-connector:uiam-connector-core")
include("uiam-connector:uiam-connector-weoa")
include("uiam-connector:uiam-connector-weopen")
include("uiam-connector:uiam-connector-weapp")
include("uiam-connector:uiam-connector-wecom")
include("uiam-connector:uiam-connector-github")
include("uiam-connector:uiam-connector-google")

include("uiam-server")

// jOOQ codegen 模块：从 Liquibase changelog 生成 Tables/Record 类（生成产物不入 git）
include("uiam-jooq")
