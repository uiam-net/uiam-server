package net.uiam.metadata.taxonomy.service

import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum

/**
 * 分类树策略 SPI
 *
 * @description
 * 引擎在删除词条前按 taxonomy 收集匹配的策略 bean 并调用；
 * 抛出业务异常即否决删除（引擎自身另做"存在子词条则拒绝"的内建校验）。
 * 业务差异（引用校验、级联摘除等）下沉到各业务域的策略实现，引擎不感知。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface MetadataTaxonomyPolicy {

    /** 本策略管辖的 taxonomy 命名空间 */
    val taxonomy: MetadataTaxonomyEnum

    /**
     * 删除前钩子（抛业务异常 = 否决）
     *
     * @param termId 被删词条内部雪花 id
     */
    fun onDelete(tenantId: Long, spaceId: Long, termId: Long)
}
