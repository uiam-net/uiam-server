package net.uiam.authz.service

/**
 * ReBAC（Relationship-Based Access Control）扩展 SPI（ADR-5）。
 *
 * 为 OpenFGA / SpiceDB 等关系图谱引擎预留热插拔扩展口；
 * 未注册实现 Bean 时，REBAC 模型与 RAG 扩展路径安全降级/fail-closed。
 */
interface RebacEngineSpi {

    /** 单次关系判定：subject 是否对 object 具备 relation 权限 */
    fun checkRelation(
        tenantId: Long?,
        spaceId: Long?,
        subjectKey: String,
        relation: String,
        objectKey: String
    ): Boolean

    /** Pre-filter 扩展：列出主体有权访问的对象 ID 列表（用于下推向量库过滤） */
    fun listAccessibleObjectIds(
        tenantId: Long?,
        spaceId: Long?,
        subjectKey: String,
        relation: String,
        objectType: String
    ): List<String>

    /** Post-filter 扩展：对候选对象 ID 批量做 ReBAC 裁剪，返回允许的子集 */
    fun filterAccessibleObjectIds(
        tenantId: Long?,
        spaceId: Long?,
        subjectKey: String,
        relation: String,
        objectType: String,
        candidateIds: List<String>
    ): List<String> = candidateIds.filter { id ->
        checkRelation(tenantId, spaceId, subjectKey, relation, "$objectType:$id")
    }
}
