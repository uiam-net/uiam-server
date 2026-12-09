package net.uiam.authn.service

import net.uiam.authn.domain.resp.ApplicationKeyResp
import java.time.Instant

/**
 * 应用密钥服务接口（对外暴露，返回 Resp）
 *
 * 功能：
 * - 查询应用密钥
 *
 * @author UIAM Team
 */
interface IApplicationKeyService {

    /** 查询应用的当前激活密钥 */
    fun findActiveKey(appId: Long): ApplicationKeyResp?

    /** 确保应用存在可用的激活密钥 */
    fun ensureActiveKey(appId: Long): ApplicationKeyResp?

    /** 查询应用的所有可见密钥（ACTIVE, PASSIVE, FUTURE） */
    fun findVisibleKeys(appId: Long): List<ApplicationKeyResp>

    /** 查询应用的已废弃密钥（可物理删除） */
    fun findObsoleteKeys(appId: Long, now: Instant): List<ApplicationKeyResp>
}