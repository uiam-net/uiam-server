package net.uiam.server.contract

import org.junit.jupiter.api.Test
import org.springframework.beans.factory.config.BeanDefinition
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider
import org.springframework.core.type.filter.AnnotationTypeFilter
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 写端点权限码覆盖守卫 + 权限码目录存在守卫（P12 批次 T8，plan §六；防漂移双保险）。
 *
 * 规则（权限码种子 26 号批 §三/§六，
 * 依据 acme REST_API_STANDARD §九.3「企业侧写端点一律挂权限码」）：
 *
 * 1. 覆盖守卫：classpath 扫描全部 `@RestController`（与 [UuidOnlyRespContractTest] 同款
 *    扫描机制）；每个 `@PostMapping/@PutMapping/@DeleteMapping/@PatchMapping` 方法必须
 *    存在 `@RequiresPermission`（方法级，缺省查类级）。豁免：
 *      - 解析出的路径均不以 `/admv1`、`/sysv1` 开头（C 端/协议面：`/v1` 前缀、`/consent`、`/mcp` 等）；
 *      - 路径均为 `/sysv1/system`（含子路径）——bootstrap 自举（`SystemInitController`）；
 *      - 显式白名单 `UserFilterController`（个人保存筛选器，owner-scoped 自助数据）。
 *    最少受检端点下限防扫描失效假绿。
 *
 *    已知非成员映射注解（结构性排除）：Kotlin **局部函数** 编译产物是 private static 且
 *    名含 `$` 的方法（如 `ScopeController.create` 体内嵌的 `activateLegacy`，编译为
 *    `create$activateLegacy`，仍带 `@PutMapping`——plan §九.3 登记的既有 ambiguous
 *    mapping bug，本批次不修）。守卫只看 public 实例方法（Spring handler 的正常形态），
 *    即结构上跳过词法嵌套在其它方法体内的注解。
 *
 * 2. 目录存在守卫：解析 `db/changelog/data` 下权限种子 yaml 的 SQL（与
 *    `PermissionPathBindingContractTest` 同款行正则提取 code 列），断言每个
 *    `@RequiresPermission` 引用的码都在目录内（fail-closed 防拼写漂移）。
 *
 * 两个守卫常驻单测（无环境门控），破坏即红。
 *
 * @author UIAM Team
 * @since 2026-10-04
 */
class WriteEndpointPermissionGuardTest {

    private val basePackage = "net.uiam"

    private val writeMappingTypes = listOf(
        PostMapping::class.java,
        PutMapping::class.java,
        DeleteMapping::class.java,
        PatchMapping::class.java,
    )

    /** 企业侧前缀（受控面）——REST 标准 §九.3 */
    private val enterprisePrefixes = listOf("/admv1", "/sysv1")

    /** bootstrap 豁免前缀：`/sysv1/system` 及其子路径（仅 SystemInitController）。
     *  注意必须带边界：`/sysv1/system-logs`（SystemLogController，已挂 system:log:clear）
     *  是普通受控端点，不是 bootstrap。 */
    private val bootstrapPrefix = "/sysv1/system"

    /**
     * 显式豁免白名单（controller 简单名 → 理由，plan §三.7）：
     * - UserFilterController：个人保存筛选器（/admv1/user-filters POST/PATCH/DELETE），
     *   owner-scoped 自助数据（与 `/v1/user` 前缀同性质），挂租户码会锁死普通成员。
     */
    private val whitelistedControllers = mapOf(
        "UserFilterController" to "个人保存筛选器（owner-scoped 自助数据）",
    )

    /** 最少受检企业侧写端点下限（防扫描失效假绿；2026-10-04 P12.1 实测 252） */
    private val minControlledEndpoints = 230

    /** 最少 @RestController 扫描数下限 */
    private val minScannedControllers = 60

    /** 最少权限码引用数下限（防假绿；2026-10-04 P12.1 实测 143） */
    private val minReferencedCodes = 130

    /** 最少目录码数下限（防假绿；2026-10-04 P12.1 实测 212） */
    private val minCatalogCodes = 200

    // ================================ 守卫 1：覆盖 ================================

    @Test
    fun `every enterprise write endpoint carries requires permission`() {
        val controllers = scanControllers()
        assertTrue(
            controllers.size >= minScannedControllers,
            "扫描到的 @RestController 过少（${controllers.size} < $minScannedControllers），class path 可能不完整——防假绿断言",
        )

        val endpoints = collectWriteEndpoints(controllers)
        assertTrue(
            endpoints.size >= minControlledEndpoints,
            "受检企业侧写端点过少（${endpoints.size} < $minControlledEndpoints），扫描可能失效——防假绿断言",
        )

        val violations = endpoints.filter { !it.annotated }
        assertEquals(
            emptyList<Violation>(),
            violations.sortedBy { "${it.controller}.${it.method}" },
            "以下企业侧写端点（/admv1/**、/sysv1/**）缺 @RequiresPermission（权限门禁对其不生效）：\n" +
                violations.sortedBy { "${it.controller}.${it.method}" }.joinToString("\n") {
                    "  - ${it.controller}.${it.method} [${it.httpMethod} ${it.paths.sorted().joinToString(", ")}]"
                } +
                "\n处理方式：按 plan §三 口径补码标注（纯 sysv1 → system:* 单码；纯 admv1 → tenant:*；" +
                "双挂载 → OR 双码），或经台账登记后加入豁免白名单（bootstrap / UserFilterController 同款）",
        )
    }

    /** 抽查扫描覆盖面：关键 controller 必须在扫描结果里（防 include filter 静默漏扫）。 */
    @Test
    fun `scan finds the known controllers`() {
        val names = scanControllers().map { it.simpleName }.toSet()
        listOf(
            "TenantController", "ScopeController", "AnnouncementController",
            "UserFilterController", "SystemInitController", "RoleController",
        ).forEach { name ->
            assertTrue(name in names, "应扫描到 $name（控制器可见性检查）")
        }
    }

    // ================================ 守卫 2：目录存在 ================================

    @Test
    fun `every referenced permission code exists in the seed catalog`() {
        val catalog = seedCatalogCodes()
        assertTrue(
            catalog.size >= minCatalogCodes,
            "权限目录码过少（${catalog.size} < $minCatalogCodes），种子解析可能失效——防假绿断言",
        )

        val referenced = referencedPermissionCodes()
        assertTrue(
            referenced.size >= minReferencedCodes,
            "引用的权限码过少（${referenced.size} < $minReferencedCodes），扫描可能失效——防假绿断言",
        )

        val missing = referenced - catalog
        assertEquals(
            emptySet<String>(),
            missing,
            "以下 @RequiresPermission 引用的码不在权限目录种子（db/changelog/data/*.yaml）内——" +
                "先补种子（26 号或后续增量）再标注，防注解与目录漂移：\n  " +
                missing.sorted().joinToString("\n  "),
        )
    }

    // ================================ 扫描 ================================

    private fun scanControllers(): List<Class<*>> {
        val provider = ClassPathScanningCandidateComponentProvider(false)
        provider.addIncludeFilter(AnnotationTypeFilter(RestController::class.java))
        return provider.findCandidateComponents(basePackage)
            .mapNotNull { beanDef: BeanDefinition ->
                runCatching { Class.forName(beanDef.beanClassName) }.getOrNull()
            }
            .filter { !it.isInterface }
            .sortedBy { it.name }
    }

    private data class Violation(
        val controller: String,
        val method: String,
        val httpMethod: String,
        val paths: Set<String>,
        val annotated: Boolean,
    )

    /** 全部受检（非豁免）企业侧写端点。 */
    private fun collectWriteEndpoints(controllers: List<Class<*>>): List<Violation> =
        controllers.flatMap { cls ->
            val bases = classBasePaths(cls)
            cls.declaredMethods.filter { it.isHandlerCandidate() }.mapNotNull { m ->
                val mappings = writeMappingTypes.mapNotNull { type -> m.getAnnotation(type)?.let { type to it } }
                if (mappings.isEmpty()) return@mapNotNull null
                val httpMethod = mappings.first().first.simpleName.removeSuffix("Mapping").uppercase()
                // 无路径的 mapping（如类级 base 下的裸 @PostMapping）视作 ""，与 base 拼出完整路径
                val paths = mappings.flatMap { (_, anno) -> annotationPaths(anno).ifEmpty { listOf("") } }
                    .flatMap { mp -> bases.ifEmpty { listOf("") }.map { b -> resolve(b, mp) } }
                    .toSet()
                val enterprisePaths = paths.filter { it.isEnterprisePath() }
                val exempt = when {
                    enterprisePaths.isEmpty() -> true // C 端/协议面
                    enterprisePaths.all { it.isBootstrapPath() } -> true // bootstrap 自举
                    cls.simpleName in whitelistedControllers -> true // 显式白名单
                    else -> false
                }
                if (!exempt) {
                    Violation(
                        controller = cls.simpleName,
                        method = m.name,
                        httpMethod = httpMethod,
                        paths = paths,
                        annotated = m.isAnnotationPresent(RequiresPermission::class.java) ||
                            cls.isAnnotationPresent(RequiresPermission::class.java),
                    )
                } else null
            }
        }

    /** Spring handler 候选：public 实例方法；排除 bridge/synthetic 与 Kotlin 局部函数编译产物（名含 `$`）。 */
    private fun Method.isHandlerCandidate(): Boolean =
        Modifier.isPublic(modifiers) && !Modifier.isStatic(modifiers) &&
            !isBridge && !isSynthetic && !name.contains("$")

    private fun classBasePaths(cls: Class<*>): List<String> =
        cls.getAnnotation(RequestMapping::class.java)
            ?.let { (it.value + it.path).toList() }
            ?.filter { it.isNotBlank() }
            ?.map { normalizePath(it) }
            ?: emptyList()

    /** 四种 Mapping 注解同构（value/path 均 String[]），反射读取免逐一 instanceof。 */
    private fun annotationPaths(anno: Annotation): List<String> {
        val type = anno.annotationClass.java
        val value = runCatching { type.getMethod("value").invoke(anno) as Array<String> }.getOrDefault(emptyArray<String>())
        val path = runCatching { type.getMethod("path").invoke(anno) as Array<String> }.getOrDefault(emptyArray<String>())
        return (value + path).filter { it.isNotBlank() }.map(::normalizePath)
    }

    private fun normalizePath(p: String): String = if (p.startsWith("/")) p else "/$p"

    /** Spring 语义：方法路径与类级 base 拼接（方法级路径以 `/` 开头同样是拼接，非覆盖）。 */
    private fun resolve(base: String, methodPath: String): String = when {
        base.isEmpty() -> methodPath.ifEmpty { "/" }
        methodPath.isEmpty() -> base
        else -> base.trimEnd('/') + "/" + methodPath.trimStart('/')
    }

    private fun String.isEnterprisePath(): Boolean = enterprisePrefixes.any { startsWith(it) }

    private fun String.isBootstrapPath(): Boolean = this == bootstrapPrefix || startsWith("$bootstrapPrefix/")

    // ================================ 目录存在 ================================

    /** 全部 @RequiresPermission 引用的码（类级 + 方法级，全 @RestController 面——注解只出现在控制器）。 */
    private fun referencedPermissionCodes(): Set<String> =
        scanControllers().flatMap { cls ->
            buildList {
                cls.getAnnotation(RequiresPermission::class.java)?.value?.let { addAll(it) }
                cls.declaredMethods.forEach { m ->
                    m.getAnnotation(RequiresPermission::class.java)?.value?.let { addAll(it) }
                }
            }
        }.toSet()

    /** 权限种子行正则（与 PermissionPathBindingContractTest 同款）：第 5 列为 code。 */
    private val seedRow = Regex(
        """\((\d+),\s*'[0-9a-f-]{36}',\s*0,\s*NULL,\s*'([^']+)',\s*'[^']*',\s*'[^']*',""" +
            """\s*'[^']*',\s*'[^']*',\s*(NULL|'[^']*'),\s*(NULL|'(?:GET|POST|PUT|DELETE|PATCH)'),\s*'(api|menu|button)',\s*'([a-z_]+)',\s*1,"""
    )

    /** 解析 data 目录权限种子 yaml 的 INSERT 行，提取全部 code（双库各出现一次，取 distinct）。 */
    private fun seedCatalogCodes(): Set<String> {
        val dataDir = javaClass.classLoader
            .getResource("db/changelog/db.changelog-master.yaml")
            ?.let { Path.of(it.toURI()).parent?.resolve("data") }
            ?: error("changelog not on classpath")
        return Files.list(dataDir).use { stream ->
            stream.filter { it.fileName.toString().endsWith(".yaml") }
                .map { seedRow.findAll(Files.readString(it)).map { m -> m.groupValues[2] }.toList() }
                .toList()
        }.flatten().toSet()
    }
}
