package net.uiam.core.service.system

import net.uiam.core.domain.resp.TenantResp

/**
 * 租户只读查询接口
 *
 * 提供最轻量的租户查询能力，用于跨模块（如 authz）的租户 ID 解析。
 * 与 ITenantBaseService 不同，本接口不包含任何写操作，实现类不依赖 authz 模块，
 * 从而避免 Bean 级别的循环依赖。
 *
 * @author UIAM Team
 */
interface ITenantQueryService {

    /**
     * 根据内部 ID 获取租户
     */
    fun getById(id: Long): TenantResp?

    /**
     * 根据 UUID 获取租户
     */
    fun getByUuid(uuid: String): TenantResp?
}
