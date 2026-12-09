package net.uiam.metadata.taxonomy.service

import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum
import net.uiam.metadata.taxonomy.domain.req.CreateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.req.TaxonomyTermQuery
import net.uiam.metadata.taxonomy.domain.req.UpdateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.resp.TaxonomyTermResp

/**
 * 统一分类树引擎服务（uuid 寻址，雪花 id 不出模块）
 *
 * 模块约定：本接口只出现 DTO 类型。
 * 树规则（引擎内建）：父必须同租户+空间+taxonomy 且存在；移动沿父链做环检测；
 * 深度上限 [MAX_DEPTH]；存在子词条拒绝删除。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface IMetadataTaxonomyService {

    /**
     * 创建词条（parentUuid 为 null = 根词条；父不存在/跨租户空间/跨 taxonomy → 400）
     */
    fun create(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        req: CreateTaxonomyTermReq
    ): TaxonomyTermResp

    /**
     * 按 uuid 取详情
     */
    fun getByUuid(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String
    ): TaxonomyTermResp

    /**
     * 整棵嵌套树（不过滤不分页，控制台树用）
     */
    fun tree(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum
    ): List<TaxonomyTermResp>

    /**
     * 平铺过滤列表（parentUuid/category/q）
     */
    fun list(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        query: TaxonomyTermQuery
    ): List<TaxonomyTermResp>

    /**
     * 部分更新（patch 语义；parentUuid 提供且不等于现值 = 移动节点，含环/深度校验）
     */
    fun update(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String,
        req: UpdateTaxonomyTermReq
    ): TaxonomyTermResp

    /**
     * 物理删除（存在子词条 → 409；删除前调用匹配 taxonomy 的策略钩子，策略抛异常即否决）
     */
    fun delete(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String
    ): Boolean

    /**
     * 引用校验（供消费方在业务事件中调用）：termUuid 为 null/空白直接放行；
     * 词条不存在 / 跨租户空间 / taxonomy 不符 / category 不符（query 传入时）→ 404/400。
     */
    fun assertReference(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        category: String?,
        termUuid: String?
    )

    companion object {
        /** 树深度上限（根为第 1 层） */
        const val MAX_DEPTH: Int = 10
    }
}
