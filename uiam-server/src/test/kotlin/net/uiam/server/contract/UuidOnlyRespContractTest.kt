package net.uiam.server.contract

import com.fasterxml.jackson.annotation.JsonIgnore
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.config.BeanDefinition
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider
import org.springframework.core.type.filter.RegexPatternTypeFilter
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import java.util.regex.Pattern
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * UUID-only 输出契约守卫（acme `UuidOnlyRespContractTest` 同款）。
 *
 * 规则（API 契约约定 §标识与命名）：
 * - 所有对外 Resp/Result 契约类禁止 Long 型雪花 id 组件（`xxxId`/`xxxIds`）；
 * - 自标识一律 uuid（String）；有意义关联用 XxxRef 小对象；
 * - `@JsonIgnore` 标注或 `internal` 前缀的内部双轨字段豁免（不出 JSON）；
 * - 嵌套 data class 与 List 泛型递归检查；
 * - 最少扫描数下限防假绿。
 *
 * @author UIAM Team
 * @since 2026-08-30
 */
class UuidOnlyRespContractTest {

    private val basePackage = "net.uiam"
    private val classNamePattern = Pattern.compile(".*(Resp|Result)$")
    private val longIdNamePattern = Pattern.compile(".*[Ii]d\$|.*[Ii]ds\$")
    private val minScannedContracts = 60

    /** 非空 Long 编译为 JVM 原生 long，可空 Long 装箱为 java.lang.Long——两种都要拦。 */
    private fun Type.isLongType(): Boolean =
        this == Long::class.java || this == Long::class.javaObjectType

    @Test
    fun `no resp or result contract exposes serialized long-typed id fields`() {
        val contractClasses = scanContractClasses()
        assertTrue(
            contractClasses.size >= minScannedContracts,
            "扫描到的契约类过少（${contractClasses.size} < $minScannedContracts），class path 可能不完整——防假绿断言"
        )

        val violations = mutableListOf<String>()
        val visited = mutableSetOf<Class<*>>()
        contractClasses.forEach { violations.addAll(checkClass(it, visited, root = true)) }

        assertEquals(
            emptyList<String>(),
            violations.sorted(),
            "以下契约类仍暴露 Long 型雪花 id（应改为 uuid 字符串、XxxRef 小对象，或标注 @JsonIgnore/internal 前缀）：\n" +
                violations.joinToString("\n")
        )
    }

    @Test
    fun `scan finds the known contract classes`() {
        val names = scanContractClasses().map { it.simpleName }.toSet()
        // 抽查已知契约，确认扫描覆盖各模块（含控制器内联 DTO 与 api 模块 Resp）
        listOf(
            "TenantResp", "ApplicationResp", "RoleResp", "AuditLogResp",
            "AnnouncementResp", "SecurityAlertResp", "UserContextResp",
            // 人类登录契约
            "QrLoginSessionResp", "WebAuthnLoginResp", "LoginOptionsResp",
        ).forEach { name ->
            assertTrue(name in names, "应扫描到 $name（各模块契约可见性检查）")
        }
    }

    // ================================ 扫描 ================================

    private fun scanContractClasses(): List<Class<*>> {
        val provider = ClassPathScanningCandidateComponentProvider(false)
        provider.addIncludeFilter(RegexPatternTypeFilter(classNamePattern))
        return provider.findCandidateComponents(basePackage)
            .mapNotNull { beanDef: BeanDefinition ->
                runCatching { Class.forName(beanDef.beanClassName) }.getOrNull()
            }
            .filter { it.isContractCandidate && it.isHttpContractPackage }
            .sortedBy { it.name }
    }

    /** 排除 companion/合成类；只检 Kotlin 声明的数据形态类。 */
    private val Class<*>.isContractCandidate: Boolean
        get() = !name.contains("$") && !isInterface && !isEnum && !isAnonymousClass

    /**
     * protocol 层显式登记的 HTTP 输出契约（全限定名）。
     * 当前所有对外 Resp 契约均已迁出 protocol 包（托管页 `/login/options` 已拆除）。
     */
    private val protocolHttpContracts = emptySet<String>()

    /**
     * protocol 包之外、按名字会被 `*Result` 启发式扫到、但实际是服务端内部管道模型
     * （不出 HTTP）的类（全限定名）。与 protocol 包排除同理：内部模型携带实体内部
     * Long id 属正常，误报会淹没真正的契约违规。登记须给出"确不出 HTTP"的证据。
     */
    private val internalPipelineModels = setOf(
        // task-8 身份解析管道结果：SocialLoginService.resolveOrProvisionIdentity →
        // WeoaEventService 内部流转，仅供 identity.* webhook 派生（webhook payload
        // 本身 uuid-only，见 IdentityWebhookPayload.toWebhookPayload()），从控制器返回值不可达。
        "net.uiam.connector.core.service.IdentityResolutionResult",
        // task-9 stage 执行器结果：引擎（task-10）在服务端内部据此回写 FlowSessionState，
        // 携带内部 Long id 属正常；对外 HTTP 面是 FlowInstanceResp（uuid-only，
        // 识别/证据经 passed_evidence/tenant Ref 表达），本类型从控制器返回值不可达。
        "net.uiam.authn.flow.stage.StageExecutionResult",
        // 嵌入式自举结果（spec 2026-12-07 §4.1-5）：EmbeddedBootstrapService.bootstrap 的
        // 服务端返回值，唯一消费方是 EmbeddedBootstrapRunner（ApplicationRunner，无 HTTP 面），
        // 仅作启动日志锚点；内部 Long id（tenantId/loginClientInternalId 等）是实体内部锚点
        // 而非对外契约字段，从任何控制器返回值不可达。
        "net.uiam.server.service.EmbeddedBootstrapResult",
    )

    /**
     * protocol 层（`net.uiam.protocol.*`）是认证管道的内部模型
     * （如 `AuthenticationResult` 在 handler 间传递内部 id），不是 HTTP 输出契约，排除；
     * [protocolHttpContracts] 中显式登记的对外契约例外纳入。
     */
    private val Class<*>.isHttpContractPackage: Boolean
        get() = (!name.startsWith("net.uiam.protocol.") || name in protocolHttpContracts) &&
            name !in internalPipelineModels

    // ================================ 检查 ================================

    private fun checkClass(clazz: Class<*>, visited: MutableSet<Class<*>>, root: Boolean): List<String> {
        if (clazz !in visited) visited.add(clazz)
        val violations = mutableListOf<String>()
        for (field in clazz.declaredFields) {
            if (field.name.startsWith("internal") || field.isJsonIgnoreAnnotated(clazz)) continue
            when {
                field.type.isLongType() && field.name.isLongIdName() ->
                    violations += "${clazz.simpleName}.${field.name}"
                else -> violations += checkNestedType(field.genericType, "${clazz.simpleName}.${field.name}", visited)
            }
        }
        // 非根（嵌套）类型只在含违规时上报，路径已带根字段名
        return violations
    }

    /** 递归检查嵌套 data class 属性与 List<T> 泛型。 */
    private fun checkNestedType(type: Type, path: String, visited: MutableSet<Class<*>>): List<String> {
        val violations = mutableListOf<String>()
        when (type) {
            is ParameterizedType -> {
                if (type.rawType == List::class.java || type.rawType == Collection::class.java) {
                    type.actualTypeArguments.forEach { arg ->
                        if (arg.isLongType()) {
                            violations += "$path (List<Long>)"
                        } else {
                            violations += checkNestedType(arg, path, visited)
                        }
                    }
                }
            }
            is Class<*> -> {
                val nested = type
                if (nested.name.startsWith("$basePackage.") &&
                    nested.isContractCandidate && nested.isHttpContractPackage && nested !in visited
                ) {
                    violations += checkClass(nested, visited, root = false).map { "$path -> $it" }
                }
            }
        }
        return violations
    }

    private fun String.isLongIdName(): Boolean = longIdNamePattern.matcher(this).matches()

    /** `@field:JsonIgnore` 落在字段上；`@get:JsonIgnore` 落在 getter 上，两处都认。 */
    private fun Field.isJsonIgnoreAnnotated(owner: Class<*>): Boolean {
        if (getAnnotation(JsonIgnore::class.java) != null) return true
        val getter = runCatching { owner.getDeclaredMethod(getterName()) }.getOrNull()
        return getter?.getAnnotation(JsonIgnore::class.java) != null
    }

    private fun Field.getterName(): String =
        "get" + name.replaceFirstChar { it.uppercase() }
}
