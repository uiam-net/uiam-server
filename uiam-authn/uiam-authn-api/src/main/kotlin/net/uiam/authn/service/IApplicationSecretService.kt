package net.uiam.authn.service

import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationSecretRotateResp

/**
 * 应用密钥管理对外接口（供 agent 等模块调用双密钥重叠轮换，避免跨 biz 耦合）。
 *
 * @author UIAM Team
 */
interface IApplicationSecretService {

    /**
     * 双密钥重叠轮换：生成新密钥替换主列，旧密钥降级 GRACE 并保留宽限期。
     */
    fun rotateSecret(applicationId: String, request: ApplicationSecretRotateReq): ApplicationSecretRotateResp
}
