import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.toolchain.JavaLanguageVersion

// -----------------------------------------------------------------------------
// 根工程统一元信息
// -----------------------------------------------------------------------------
group = "net.uiam"
version = libs.versions.uiam.get()

// -----------------------------------------------------------------------------
// 插件版本声明
// -----------------------------------------------------------------------------
// 在根声明版本（apply false），子模块用 kotlin("jvm") / kotlin("plugin.spring")
// / id("org.springframework.boot") 等不带 version 引用，自动继承这里的版本。
plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.spring) apply false
    alias(libs.plugins.spring.boot) apply false
}

// -----------------------------------------------------------------------------
// Maven 本地仓库策略
// -----------------------------------------------------------------------------
// 按以下优先级确定 Maven 本地仓库路径：
// 1. gradle.properties 中的 maven.repo.local
// 2. XDG_DATA_HOME（典型 ~/.local/share）
// 3. MAVEN_USER_HOME
// 4. ~/.local/share/maven/repository（存在时）
// 5. 默认 ~/.m2/repository
// 4 的探测兜底不可省：GUI 应用（IDE）不加载 ~/.zshenv，XDG_DATA_HOME/MAVEN_USER_HOME
// 缺失时若直接落到 ~/.m2/repository，unilibs 本地构件全部解析失败，
// 连带 unilibs BOM 失效、其管理的依赖版本变空（与 settings.gradle.kts 同步维护）。
val mavenRepoLocalFromGradleProperty = providers.gradleProperty("maven.repo.local").orNull
val mavenRepoLocalFromXdg = providers.environmentVariable("XDG_DATA_HOME").orNull?.let { "$it/maven/repository" }
val mavenRepoLocalFromMavenUserHome = providers.environmentVariable("MAVEN_USER_HOME").orNull?.let { "$it/repository" }
val probedXdgMavenRepoLocal = java.nio.file.Path.of(System.getProperty("user.home"), ".local/share/maven/repository")
    .takeIf { java.nio.file.Files.isDirectory(it) }?.toString()
val defaultMavenRepoLocal = "${System.getProperty("user.home")}/.m2/repository"
val effectiveMavenLocalRepo = mavenRepoLocalFromGradleProperty
    ?: mavenRepoLocalFromXdg
    ?: mavenRepoLocalFromMavenUserHome
    ?: probedXdgMavenRepoLocal
    ?: defaultMavenRepoLocal

// publishToMavenLocal 实际读取的是 JVM system property，
// 所以在构建初始化阶段统一写回，确保发布路径与上面的计算结果一致。
System.setProperty("maven.repo.local", effectiveMavenLocalRepo)

// -----------------------------------------------------------------------------
// allprojects：仓库配置
// -----------------------------------------------------------------------------
// 本地 Maven 仓库只对 unilibs 坐标组解析，避免污染其它依赖；远程仓库顺序：
// mavenCentral → Spring milestone → Spring snapshot（部分里程碑版本需要）。
allprojects {
    // 所有子项目继承根的 group / version（原由 subprojects 块处理，现统一放 allprojects）。
    group = rootProject.group
    version = rootProject.version

    repositories {
        maven {
            name = "unilibsMavenLocal"
            url = uri(effectiveMavenLocalRepo)
            content {
                includeGroup("tech.zhenbei")
            }
        }
        mavenCentral()
        maven {
            name = "springMilestone"
            url = uri("https://repo.spring.io/milestone")
        }
        maven {
            name = "springSnapshot"
            url = uri("https://repo.spring.io/snapshot")
        }
    }
}

// -----------------------------------------------------------------------------
// subprojects：统一构建约定（原生写法，替代原 convention plugin）
// -----------------------------------------------------------------------------
// 所有子模块共享：Java/Kotlin toolchain、编译参数、unilibs BOM、测试基线。
// 子模块只需声明自己用哪些插件（kotlin/spring-boot）+ 具体依赖，其余自动继承。
// 版本号在根脚本作用域读取（subprojects 块内无 libs 访问器）。
val targetJavaVersion = libs.versions.javaversion.get().toInt()
val toolchainJavaVersion = libs.versions.javaToolchain.get().toInt()
val unilibsVersion = libs.versions.unilibs.get()

subprojects {
    // 约定只对应用了 java 插件的模块生效（所有子模块都会应用 java-library 或 spring-boot）。
    plugins.withId("java") {
        // unilibs BOM：所有依赖版本的唯一约定（像 Maven 的 dependencyManagement）。
        // 加到 implementation / annotationProcessor / compileOnly 三个配置，
        // 确保非 implementation 链（如注解处理器）也受 BOM 约束。
        val bom = dependencies.platform("tech.zhenbei:unilibs-dependencies:$unilibsVersion")
        dependencies.add("implementation", bom)
        dependencies.add("annotationProcessor", bom)
        dependencies.add("compileOnly", bom)

        // unilibs-rest：5.2.x 起承载 PageResult/分页契约（自 unilibs-common 拆出，包名
        // tech.zhenbei.unilibs.rest.pagination），几乎所有模块用到，随 BOM 集中引入
        dependencies.add("implementation", "tech.zhenbei:unilibs-rest")

        // Java toolchain + 目标版本
        extensions.configure<org.gradle.api.plugins.JavaPluginExtension> {
            toolchain.languageVersion.set(JavaLanguageVersion.of(toolchainJavaVersion))
            withSourcesJar()
        }
        tasks.withType<JavaCompile>().configureEach {
            options.release.set(targetJavaVersion)
            options.compilerArgs.add("-parameters")
        }

        // 测试基线（kotlin-test 提供 kotlin.test.assertEquals 等断言）
        dependencies.add("testImplementation", "org.jetbrains.kotlin:kotlin-test-junit5")
        dependencies.add("testImplementation", "org.springframework.boot:spring-boot-starter-test")
        tasks.withType<Test>().configureEach { useJUnitPlatform() }
    }

    // Kotlin 编译参数（仅对应用了 kotlin 的模块生效）
    plugins.withId("org.jetbrains.kotlin.jvm") {
        extensions.configure<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension> {
            jvmToolchain(toolchainJavaVersion)
            compilerOptions {
                jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.fromTarget(targetJavaVersion.toString()))
                jvmDefault.set(org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode.NO_COMPATIBILITY)
                freeCompilerArgs.addAll(
                    "-Xjsr305=strict",
                    "-java-parameters",
                    // 字节码目标 JDK 21。（曾因旧命名空间撞 Kotlin 保留包校验而需要
                    // -Xallow-kotlin-package，net.uiam 下已验证不再需要。）
                    "-Xjdk-release=21"
                )
            }
        }
    }
}

// -----------------------------------------------------------------------------
// 聚合发布任务
// -----------------------------------------------------------------------------
// 自动聚合所有子项目的 publishToMavenLocal 任务，无需手写模块路径列表。
// tasks.register("publishAllToMavenLocal") {
//     group = "publishing"
//     description = "Publishes all library modules to Maven Local repository"
//     dependsOn(subprojects.flatMap { it.tasks.withType<PublishToMavenLocal>().toList() })
// }
