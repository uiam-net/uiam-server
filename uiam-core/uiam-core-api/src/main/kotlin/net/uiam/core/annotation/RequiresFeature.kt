package net.uiam.core.annotation

import net.uiam.core.domain.enums.Feature

/**
 * 空间功能特性门控注解
 *
 * 标记需要特定空间功能特性才能访问的 Controller/Service 方法。
 * 当 SpaceFeatureService 检测到指定特性未启用时，抛出 FEATURE_DISABLED 异常。
 *
 * 使用示例：
 * ```kotlin
 * @RequiresFeature(Feature.ORGANIZATION)
 * fun getOrganizationMembers() { ... }
 *
 * @RequiresFeature([Feature.SELF_REGISTRATION, Feature.SOCIAL_LOGIN], match = MatchMode.ANY)
 * fun handleSocialSignup() { ... }
 * ```
 *
 * @param value 需要检查的功能特性列表
 * @param match 匹配模式：ALL=所有特性都必须启用，ANY=任一特性启用即可
 * @author UIAM Team
 * @since 2026-04-22
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class RequiresFeature(
    val value: Array<Feature>,
    val match: MatchMode = MatchMode.ALL
)

/**
 * 特性匹配模式
 */
enum class MatchMode {
    /** 所有特性都必须启用（AND） */
    ALL,
    /** 任一特性启用即可（OR） */
    ANY
}
