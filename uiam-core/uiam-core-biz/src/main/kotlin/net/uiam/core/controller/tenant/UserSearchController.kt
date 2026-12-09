package net.uiam.core.controller.tenant

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.query.UserSearchCriteria
import net.uiam.core.domain.resp.UserResp
import net.uiam.core.service.search.UserSearchService
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 成员高级搜索 Controller（Task 14）。
 *
 * 薄层：上下文绑定（tenant/space）与管线编排全部在 [UserSearchService];
 * 空间上下文经 SpaceContextFilter（X-Space-Id）绑定,与 AttributeController 同一约定。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Tag(name = "👤 租户用户管理", description = "租户管理员跨空间管理所有用户")
@RestController
class UserSearchController(
    private val userSearchService: UserSearchService
) {

    @PostMapping("/admv1/users/search")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "高级搜索用户",
        description = "条件树（and/or/not + 固定字段/扩展属性叶子）+ 分页排序。" +
            "排序字段白名单: created_at/updated_at/username/display_name,方向 asc/desc,默认 created_at desc;" +
            "白名单外或条件树非法 → 41409;空条件树 = 纯浏览。" +
            "本端点为 REST 标准 §三（唯一读取端点）禁止的存量碎片,已登记待整改" +
            "（API 契约约定 §十.1）;" +
            "GET /admv1/users 的 filter 已承载动态扩展属性/is_empty/contains 语义（语法规格 v1,2026-10-04）," +
            "仅条件树 NOT 组尚无 GET 等价;删除门控已解除,迁移消费端后按弃用流程移除。"
    )
    @Deprecated(
        "POST 读碎片。GET /admv1/users 的 filter 已承载动态扩展属性/is_empty/contains 语义" +
            "（语法规格 v1,2026-10-04）,仅条件树 NOT 组尚无 GET 等价;" +
            "移除以收敛完成并通过 §十二.2 弃用流程为前提,勿用于新集成。"
    )
    fun search(@RequestBody criteria: UserSearchCriteria): PageResult<UserResp> {
        return userSearchService.search(criteria)
    }
}
