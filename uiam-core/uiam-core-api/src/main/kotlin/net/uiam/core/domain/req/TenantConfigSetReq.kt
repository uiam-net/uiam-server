package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 设置租户配置请求
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantConfigSetReq(
    /**
     * 配置键
     */
    @field:NotBlank(message = "配置键不能为空")
    @field:Size(max = 100, message = "配置键长度不能超过100字符")
    @field:JsonProperty("key")
    val key: String,

    /**
     * 配置值
     */
    @field:NotBlank(message = "配置值不能为空")
    @field:JsonProperty("value")
    val value: String,

    /**
     * 数据类型：string, number, boolean, json
     */
    @field:JsonProperty("data_type")
    val dataType: String = "string",

    /**
     * 描述（可选）
     */
    @field:Size(max = 500, message = "描述长度不能超过500字符")
    @field:JsonProperty("description")
    val description: String? = null
)

/**
 * 批量设置租户配置请求
 *
 * 构造期校验失败抛 ProblemException（code=`validation_error`，400）——configs 为空或超量
 * 是请求内容问题，不能落 500。注意：经 Jackson 反序列化触发时异常会被包装为
 * HttpMessageNotReadableException，HTTP 状态不变（仍 400），此处保证的是
 * 编程式构造与服务层直调时拿到统一业务错误契约。
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class BatchSetTenantConfigReq(
    /**
     * 配置列表
     */
    @field:JsonProperty("configs")
    val configs: List<TenantConfigSetReq>
) {
    init {
        throwError(
            should = configs.isEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "配置列表不能为空"
        )
        throwError(
            should = configs.size > 100,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "批量配置数量不能超过100"
        )
    }
}
