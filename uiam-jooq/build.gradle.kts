// UIAM jOOQ Codegen Module
// 从 Liquibase changelog 生成类型安全的 Tables/Record 类，替代各 repository 手写 DSL.field(DSL.name(...))。
// 生成产物在 src/main/jooq，不入 git，每次 build 重新生成。

import org.gradle.api.tasks.JavaExec

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM jOOQ - Generated Tables/Record classes from Liquibase schema"

// codegen 专用配置（不污染主 classpath）
val jooqCodegenConf by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

dependencies {
    // jOOQ 运行时：与其他 biz 模块统一，走 unilibs-jooq-spring-boot-starter。
    // 它经 spring-boot-starter-jooq 传递 org.jooq:jooq，故无需在 catalog 重复定义该库。
    // 这些 Spring 运行时依赖（spring-boot-jooq / HikariCP / spring-jdbc）在最终 boot 产物中
    // 因其他模块已引入而全部去重，不增加任何额外体积。
    api("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // codegen 执行需要的全部依赖
    jooqCodegenConf(libs.jooq.codegen)
    jooqCodegenConf(libs.jooq.meta)
    jooqCodegenConf(libs.jooq.meta.extensions.liquibase)
    // codegen 配置是独立创建的，不继承 implementation，所以根 build.gradle.kts 中通过
    // implementation 注入的 unilibs BOM 不会作用到这里。这里显式接入 BOM，让 jOOQ 工具链
    // 版本由 BOM 统一管理，无需在 version catalog 中重复定义 jOOQ 版本号。
    jooqCodegenConf(platform(libs.unilibs.dependencies))
}

// codegen 配置文件与输出目录（直接用 File，避免 Provider API 与 ExtensionContainer.get 冲突）
val codegenConfigFile = file("src/main/resources/jooq-codegen.xml")
val codegenOutputDir = file("src/main/jooq")
val rootResourcesDir = file("${rootProject.projectDir}/uiam-server/src/main/resources")

// 自定义 codegen 任务：直接调 org.jooq.codegen.GenerationTool
tasks.register<JavaExec>("jooqCodegen") {
    group = "build"
    description = "Generates jOOQ Tables/Record classes from Liquibase changelog"

    // configuration cache 兼容：配置阶段把路径解析为任务局部 val，
    // doFirst 只捕获可序列化的 File，不引用脚本对象（Build_gradle）或 Project，
    // 否则缓存复用时引用被置 null，报 this$0 is null。
    val configXml: File = codegenConfigFile
    val outputDir: File = codegenOutputDir
    val rootResDir: File = rootResourcesDir
    val tmpConfig: File = layout.buildDirectory.file("jooq-codegen-resolved.xml").get().asFile

    inputs.file(configXml)
    inputs.dir(rootResDir)
    outputs.dir(outputDir)

    doFirst {
        // 替换 XML 中的占位符为实际路径，写到临时文件
        val resolvedXml = configXml.readText().replace(
            "\${rootproject.dir}/uiam-server/src/main/resources",
            rootResDir.absolutePath
        )
        tmpConfig.parentFile.mkdirs()
        tmpConfig.writeText(resolvedXml)
        // 清空旧产物，确保删除的表不会残留
        outputDir.deleteRecursively()
        args = listOf(tmpConfig.absolutePath)
    }

    classpath = jooqCodegenConf
    mainClass.set("org.jooq.codegen.GenerationTool")
}

// 让 Kotlin/Java 编译依赖 codegen 并把生成目录纳入 sourceSet
sourceSets {
    main {
        java {
            srcDir("src/main/jooq")
        }
    }
}

tasks.named("compileKotlin").configure { dependsOn("jooqCodegen") }
tasks.named("compileJava").configure { dependsOn("jooqCodegen") }

// sourcesJar 由 convention plugin 创建，但它不知道 src/main/jooq 是 codegen 产物，
// 需显式声明依赖，否则 Gradle 任务依赖校验会报 implicit_dependency 错误。
tasks.matching { it.name == "sourcesJar" }.configureEach { dependsOn("jooqCodegen") }
