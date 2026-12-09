package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 应用公钥 JWK Set 上传请求（integration-scenarios 025）
 *
 * private_key_jwt 客户端认证：集成方把**公钥** JWK Set 登记到 uiam，
 * 私钥永不离开集成方。全量替换语义（PUT）——新集合直接覆盖旧集合，
 * 轮换 = 上传含新旧两个 kid 的集合。
 *
 * 仅接受公钥材料（RSA: kty/kid/n/e；EC: kty/kid/crv/x/y），
 * 服务端校验拒绝任何私钥字段（d/p/q/dp/dq/qi/k）。
 *
 * @author UIAM Team
 */
@Schema(description = "应用公钥 JWK Set 上传请求（private_key_jwt 客户端认证，全量替换语义）")
data class ApplicationJwksReq(
    @field:Schema(
        description = "公钥列表（仅公钥材料；RSA 需 kty/kid/n/e，EC 需 kty/kid/crv/x/y；支持多 kid 轮换窗口）",
        example = """[{"kty":"RSA","kid":"wb-2026-09","n":"...","e":"AQAB"}]"""
    )
    @field:JsonProperty("keys")
    val keys: List<Map<String, String>>
)
