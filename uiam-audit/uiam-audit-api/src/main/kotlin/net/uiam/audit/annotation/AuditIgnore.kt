package net.uiam.audit.annotation

/**
 * 审计忽略注解
 *
 * 标注在 Controller 类或方法上，全局兜底审计切面（GlobalControllerAuditAspect）跳过不记录。
 * 典型场景：POST 形式的纯查询端点（/search、/check、/verify）——写法上是 POST、语义上是读。
 *
 * 已有显式 @Audited 的方法无需此注解（兜底切面对 @Audited 方法本就跳过，避免双写）。
 *
 * @author UIAM Team
 */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
@MustBeDocumented
annotation class AuditIgnore
