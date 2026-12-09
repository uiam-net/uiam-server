package net.uiam.core.service.attribute

import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.metadata.attribute.domain.resp.AttributeValueResp

/**
 * 成员扩展属性值服务（值链路：读翻译 / 写门禁 / 列表回填 / 创建必填校验）
 *
 * 模块约定（同 [net.uiam.core.service.identity.IMembershipInternalService] 先例）：
 * 方法签名引用 [MembershipEntity]（biz 模块类型），因此接口定义在 core-biz，
 * 不进 core-api —— core-api 接口不引用 Entity 类型。
 *
 * 值语义：
 * - 外部契约一律 fieldUuid 键控；存储形态为 membership.extensions 的 `f_<fieldId>` token。
 * - null / 空串 / 空数组 = 删除该字段值（对全部值类型一致，含 NUMBER/DATE）。
 * - SELECT/MULTISELECT 请求传选项 uuid，服务端翻译为 option_value 存储；读侧反向翻译。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface IMembershipAttributeValuesService {

    /**
     * 读：当前角色可见字段 + extensions 翻译（option_value → 选项 uuid）。
     *
     * 孤儿值（选项已软删/翻译不到）value 原样返回、optionUuid(s) = null。
     * 仅返回有存储值的字段。
     */
    fun getFieldValues(membership: MembershipEntity, roleIds: List<Long>): List<AttributeValueResp>

    /**
     * 写：按 fieldUuid 键控合并；null/空 = 删键；角色 editable 门禁。
     *
     * 逐字段 resolveAccess：不可见 → ATTRIBUTE_PERMISSION_DENIED；
     * 可见但不可编辑 → ATTRIBUTE_NOT_EDITABLE；roleIds 为空集 = 继承默认（可见+可编辑）。
     * 先 mergeExtensions 后 removeExtensionKeys；两者皆空时跳过写。
     *
     * @return 受影响行数（以 mergeExtensions 返回计，无 merge 则 0）
     */
    fun replaceFieldValues(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        values: Map<String, Any?>,
        roleIds: List<Long>
    ): Int

    /**
     * 列表回填：仅 list_visible 字段（无角色门禁，规格 §6.4 空间级列表语义）。
     *
     * 批量 listExtensionsByIds + 按字段批量取选项，不逐行 N+1。
     */
    fun enrichListValues(memberships: List<MembershipEntity>): Map<Long, List<AttributeValueResp>>

    /**
     * 创建用户时 required 校验：required=true 的活行字段缺失值
     * （不在 values 或值为 null/""/空数组）→ ATTRIBUTE_VALUE_INVALID。
     *
     * 租户上下文取自 RequestContext。
     */
    fun validateRequiredOnCreate(spaceId: Long, values: Map<String, Any?>)
}
