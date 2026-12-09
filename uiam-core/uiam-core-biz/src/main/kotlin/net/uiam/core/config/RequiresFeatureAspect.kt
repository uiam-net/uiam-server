package net.uiam.core.config

import net.uiam.core.annotation.MatchMode
import net.uiam.core.annotation.RequiresFeature
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.space.ISpaceFeatureService
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.aspectj.lang.reflect.MethodSignature
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component

/**
 * @RequiresFeature 注解的 AOP 切面
 *
 * 拦截带有 @RequiresFeature 注解的方法，在执行前检查当前空间是否启用了所需功能特性。
 * 支持方法级和类级注解（方法级优先级更高）。
 *
 * @author UIAM Team
 * @since 2026-04-22
 */
@Aspect
@Component
class RequiresFeatureAspect(
    private val spaceFeatureService: ISpaceFeatureService
) {

    private val logger = LoggerFactory.getLogger(RequiresFeatureAspect::class.java)

    @Around("@annotation(net.uiam.core.annotation.RequiresFeature)")
    fun checkFeature(joinPoint: ProceedingJoinPoint): Any? {
        val signature = joinPoint.signature as MethodSignature
        val method = signature.method

        val annotation = method.getAnnotation(RequiresFeature::class.java)
            ?: joinPoint.target.javaClass.getAnnotation(RequiresFeature::class.java)
            ?: return joinPoint.proceed()

        val spaceId = RequestContext.getSpaceId()
        if (spaceId == null) {
            logger.warn("No spaceId in context for @RequiresFeature check on {}", method.name)
            throwError(ErrorCodeEnum.FEATURE_DISABLED, "无法确定当前空间")
        }

        val features = annotation.value
        val matchMode = annotation.match

        val checkResults = features.associateWith { feature ->
            spaceFeatureService.isFeatureEnabled(spaceId, feature)
        }

        val allowed = when (matchMode) {
            MatchMode.ALL -> checkResults.values.all { it }
            MatchMode.ANY -> checkResults.values.any { it }
        }

        if (!allowed) {
            val disabledFeatures = checkResults.filter { !it.value }.keys
            logger.debug(
                "Feature check failed: required {} of {}, disabled: {}",
                if (matchMode == MatchMode.ALL) "ALL" else "ANY",
                features.map { it.name },
                disabledFeatures.map { it.name }
            )
            throwError(
                ErrorCodeEnum.FEATURE_DISABLED,
                "功能 '${disabledFeatures.first().description}' 在当前空间未启用"
            )
        }

        return joinPoint.proceed()
    }
}
