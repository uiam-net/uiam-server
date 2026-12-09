package net.uiam.authz.engine.abac

import java.util.concurrent.ConcurrentHashMap
import org.slf4j.LoggerFactory
import org.springframework.context.expression.MapAccessor
import org.springframework.expression.Expression
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.DataBindingPropertyAccessor
import org.springframework.expression.spel.support.SimpleEvaluationContext
import org.springframework.stereotype.Component
import net.uiam.authz.domain.model.AuthorizationRequest

/**
 * ABAC 条件求值器（沙箱化 SpEL）
 *
 * 安全约束：
 * - `SimpleEvaluationContext` 禁用类型引用（`T(...)`）、构造器（`new ...`）、bean 引用（`@bean`）；
 * - 表达式长度上限 [MAX_LENGTH]；
 * - 解析失败、求值异常、非布尔结果一律按"不匹配"处理（fail-closed），只记 warn 不中断请求。
 *
 * 求值 root 为 [ConditionRoot]：`subject.xxx` / `resource.xxx` / `env.xxx` 三个命名空间
 * （Map 访问经 [MapAccessor]，`subject['xxx']` 与 `subject.xxx` 两种语法均可用）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class AbacConditionEvaluator {

    private val logger = LoggerFactory.getLogger(AbacConditionEvaluator::class.java)
    private val parser = SpelExpressionParser()

    /** 解析结果缓存：condition 文本 → (是否合法, Expression 或错误消息)。条件在运行期不变，可安全缓存。 */
    private val parseCache = ConcurrentHashMap<String, Pair<Boolean, Any?>>()

    /**
     * 对请求求值条件表达式；任何失败路径均返回 false
     */
    fun evaluate(condition: String, request: AuthorizationRequest): Boolean {
        if (condition.length > MAX_LENGTH) {
            logger.warn("ABAC 条件超长（{} > {}），按不匹配处理", condition.length, MAX_LENGTH)
            return false
        }
        val (ok, parsed) = parsedExpression(condition)
        if (!ok || parsed !is Expression) {
            return false
        }
        val context = SimpleEvaluationContext
            .forPropertyAccessors(MapAccessor(false), DataBindingPropertyAccessor.forReadOnlyAccess())
            .withRootObject(
                // Map 根：MapAccessor 覆盖 subject/resource/env/agent/delegation/action 多级属性；
                // 只读 DataBindingPropertyAccessor 补足值对象属性（如 env.now.hour）。
                // 命名空间 Map 经宽松包装：缺失属性求值为 null（subject.missing == null 合法）。
                mapOf(
                    NAMESPACE_SUBJECT to LenientAttributeMap(request.subject.attributes),
                    NAMESPACE_RESOURCE to LenientAttributeMap(request.resource.attributes),
                    NAMESPACE_ENV to LenientAttributeMap(request.environment),
                    NAMESPACE_AGENT to LenientAttributeMap(request.agent),
                    NAMESPACE_DELEGATION to LenientAttributeMap(request.delegation),
                    NAMESPACE_ACTION to LenientAttributeMap(
                        mapOf(
                            "name" to request.action,
                            "args" to LenientAttributeMap(request.actionArgs),
                        )
                    ),
                )
            )
            .build()
        return try {
            parsed.getValue(context, Boolean::class.java) == true
        } catch (ex: Exception) {
            logger.warn("ABAC 条件求值失败，按不匹配处理: error={}", ex.message)
            false
        }
    }

    /**
     * 语法校验（管理端 validation 端点用）
     *
     * @return 错误消息列表；空列表表示合法
     */
    fun validate(condition: String): List<String> {
        if (condition.isBlank()) {
            return listOf("条件表达式不能为空")
        }
        if (condition.length > MAX_LENGTH) {
            return listOf("条件表达式超过 $MAX_LENGTH 字符上限")
        }
        unsafePatterns.forEach { (regex, reason) ->
            if (regex.containsMatchIn(condition)) {
                return listOf(reason)
            }
        }
        val (ok, parsed) = parsedExpression(condition)
        return if (ok) emptyList() else listOf(parsed?.toString() ?: "表达式解析失败")
    }

    /**
     * 沙箱禁用构造的静态扫描：解析合法但求值必失败的类型引用/构造器/bean 引用，
     * 以及赋值（SimpleEvaluationContext 默认禁写），在校验阶段提前拦截。
     */
    private val unsafePatterns: List<Pair<Regex, String>> = listOf(
        Regex("""\bT\s*\(""") to "不允许类型引用 T(...)",
        Regex("""\bnew\s""") to "不允许构造器调用 new ...",
        Regex("""@[a-zA-Z_]\w*""") to "不允许 bean 引用 @...",
        Regex("""[^=!<>]=[^=]""") to "不允许赋值操作",
    )

    /** 带上限的解析缓存读取；超上限时整体清空（策略量级远达不到） */
    private fun parsedExpression(condition: String): Pair<Boolean, Any?> {
        if (parseCache.size >= PARSE_CACHE_MAX) {
            parseCache.clear()
        }
        return parseCache.computeIfAbsent(condition) { parse(condition) }
    }

    /** 返回 (解析是否成功, Expression 或错误消息) */
    private fun parse(condition: String): Pair<Boolean, Any?> = try {
        true to parser.parseExpression(condition)
    } catch (ex: Exception) {
        false to (ex.message ?: "表达式解析失败")
    }

    /**
     * 宽松属性 Map：对任意 key 声明 containsKey=true，缺失值经 get 返回 null。
     * 让 MapAccessor 读到"属性缺失"而不是抛 EL1008E，使 `subject.missing == null`
     * 成为合法守卫写法。
     */
    private class LenientAttributeMap(
        private val delegate: Map<String, Any?>,
    ) : Map<String, Any?> by delegate {
        override fun containsKey(key: String): Boolean = true
        override fun get(key: String): Any? = delegate[key]
    }

    companion object {
        /** 表达式长度上限 */
        const val MAX_LENGTH = 2000

        /** SpEL 求值根 Map 的命名空间键 */
        const val NAMESPACE_SUBJECT = "subject"
        const val NAMESPACE_RESOURCE = "resource"
        const val NAMESPACE_ENV = "env"
        const val NAMESPACE_AGENT = "agent"
        const val NAMESPACE_DELEGATION = "delegation"
        const val NAMESPACE_ACTION = "action"

        private const val PARSE_CACHE_MAX = 1024
    }
}
