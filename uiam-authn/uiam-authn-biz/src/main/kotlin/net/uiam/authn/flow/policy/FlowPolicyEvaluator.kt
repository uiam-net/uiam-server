package net.uiam.authn.flow.policy

import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.DataBindingMethodResolver
import org.springframework.expression.spel.support.SimpleEvaluationContext
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.enums.PolicyModeEnum

/**
 * 一组策略的评估结论（flow 引擎路由依据，spec §七）
 *
 * @param requirementSatisfied 全部 REQUIRE 策略满足（含 negate 反转后）为 true；
 *   false → 引擎跳过当前 binding
 * @param denied 任一 DENY 策略不满足（含 negate 反转后）为 true；
 *   true → 引擎终止 flow（DENY 语义：条件即"放行门槛"，不满足即拦截）
 * @param failureNames 未满足的策略名（审计/诊断用）
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class PolicyVerdict(
    val requirementSatisfied: Boolean,
    val denied: Boolean,
    val failureNames: List<String>,
)

/**
 * flow 策略评估器（spec §七）：对挂载在 binding 上的策略集做 SpEL 条件判定
 *
 * 沙箱（与授权侧 [net.uiam.authz.service.IPolicyDecisionService] 的
 * fail-closed 哲学同源）：表达式在
 * `SimpleEvaluationContext.forReadOnlyDataBinding()` 下求值，仅支持对
 * [FlowEvalContext] 只读属性绑定与基础方法调用，天然禁用类型引用 `T(...)`、
 * 构造器 `new`、bean 引用 `@bean`、静态调用——求值时抛异常即按"不满足"处理。
 *
 * fail-closed 规则（永不抛出）：
 * - null/空白条件恒真（未配置即不设限）；
 * - 解析失败、求值异常、非布尔结果一律视为不满足（false）；
 * - 仅 REQUIRE/DENY 两种模式参与判定，其余模式忽略。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
class FlowPolicyEvaluator {

    private val parser = SpelExpressionParser()

    /**
     * 评估策略集，返回聚合 [PolicyVerdict]；只统计启用且未删除的策略
     * （[AuthnPolicyEntity.isActive]）
     */
    fun evaluate(policies: List<AuthnPolicyEntity>, ctx: FlowEvalContext): PolicyVerdict {
        var requirementSatisfied = true
        var denied = false
        val failures = mutableListOf<String>()
        for (p in policies.filter { it.isActive() }) {
            val raw = evalCondition(p.condition, ctx)
            val passed = if (p.negate) !raw else raw
            when {
                p.mode == PolicyModeEnum.DENY.name && !passed -> { denied = true; failures += p.name ?: "policy" }
                p.mode == PolicyModeEnum.REQUIRE.name && !passed -> { requirementSatisfied = false; failures += p.name ?: "policy" }
            }
        }
        return PolicyVerdict(requirementSatisfied, denied, failures)
    }

    /**
     * 求值单条条件；null/空白条件恒真；解析/求值异常一律 false（fail-closed）
     *
     * 方法解析器必须显式挂 [DataBindingMethodResolver.forInstanceMethodInvocation]
     * （仅实例方法，静态方法与 `java.lang.Object` 方法被过滤）：`forReadOnlyDataBinding()`
     * 默认不注册任何 MethodResolver，`startsWith(...)` 这类实例方法调用会直接
     * EL1004E 失败。类型引用/构造器/静态调用/bean 引用仍由 SimpleEvaluationContext
     * 本身禁用（无 TypeLocator/BeanResolver），沙箱边界不变。
     */
    private fun evalCondition(condition: String?, ctx: FlowEvalContext): Boolean {
        if (condition.isNullOrBlank()) return true
        return try {
            val expr = parser.parseRaw(condition)
            val evalCtx = SimpleEvaluationContext.forReadOnlyDataBinding()
                .withMethodResolvers(DataBindingMethodResolver.forInstanceMethodInvocation())
                .withRootObject(ctx)
                .build()
            expr.getValue(evalCtx, Boolean::class.java) ?: false
        } catch (ex: Exception) {
            false
        }
    }

    /**
     * dry-run 校验条件表达式语法：只解析不求值，返回错误列表（空 = 合法）。
     * 不感知运行时上下文，故仅能发现语法层问题（属性不存在等在求值时 fail-closed）。
     */
    fun validateCondition(condition: String): List<String> = try {
        parser.parseRaw(condition); emptyList()
    } catch (ex: Exception) {
        listOf(ex.message ?: "条件表达式非法")
    }
}
