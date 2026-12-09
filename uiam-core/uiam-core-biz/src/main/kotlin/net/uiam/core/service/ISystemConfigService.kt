package net.uiam.core.service

import org.jooq.Condition
import org.jooq.SortField
import net.uiam.core.domain.entity.SystemConfigEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 系统配置 Service 接口
 *
 * @author UIAM Team
 */
interface ISystemConfigService {

    /** 创建配置 */
    fun create(req: CreateSystemConfigReq): SystemConfigEntity

    /** 更新配置 */
    fun update(id: Long, req: UpdateSystemConfigReq): SystemConfigEntity

    /** 删除配置（系统内置不可删） */
    fun delete(id: Long)

    /** 按 ID 查询 */
    fun getById(id: Long): SystemConfigEntity

    /** 按 UUID 查询 */
    fun getByUuid(uuid: String): SystemConfigEntity

    /** 按 key 查询当前上下文下的配置 */
    fun getByKey(key: String): SystemConfigEntity?

    /** 读取配置值（带默认值） */
    fun getValue(key: String, default: String? = null): String?

    /** 读取布尔配置 */
    fun getBoolean(key: String, default: Boolean = false): Boolean

    /** 读取整型配置 */
    fun getInt(key: String, default: Int = 0): Int

    /** 按分类列出（可见） */
    fun listByCategory(category: String): List<SystemConfigEntity>

    /** 分页查询（统一查询标准入口）：extraCondition 为适配器编译产物，orderBy 为白名单排序 */
    fun pageByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SystemConfigEntity>
}

/** 创建配置请求 */
data class CreateSystemConfigReq(
    val category: String = "common",
    val configKey: String,
    val configValue: String? = null,
    val valueType: String = "string",
    val description: String? = null,
    val visible: Int = 1,
    val status: Int = 1
)

/** 更新配置请求 */
data class UpdateSystemConfigReq(
    val category: String? = null,
    val configValue: String? = null,
    val valueType: String? = null,
    val description: String? = null,
    val visible: Int? = null,
    val status: Int? = null
)

/** 配置查询 */
data class SystemConfigQuery(
    val category: String? = null,
    val keyword: String? = null,
    val status: Int? = null,
    val pageNum: Long = 1,
    val pageSize: Long = 20
)
