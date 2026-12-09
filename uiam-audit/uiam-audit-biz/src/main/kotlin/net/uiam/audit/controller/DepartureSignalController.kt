package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.req.CreateDepartureSignalReq
import net.uiam.audit.domain.resp.DepartureSignalResp
import net.uiam.audit.service.impl.DepartureSignalService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 离职信号 Controller（employee-risk-profiling P16）。
 *
 * 以成员 uuid 寻址的 PUT/GET/DELETE（每成员一条信号，PUT 为登记/覆盖语义）。
 * 撤销监控即 DELETE（软删）——窗口与 DEPARTING 标签随之自动摘除。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Tag(name = "👥 成员风险画像", description = "登录信号/权限组合/离职窗口聚合的员工风险画像与解释")
@RestController
class DepartureSignalController(
    private val departureSignalService: DepartureSignalService
) {

    @Operation(
        summary = "登记/覆盖离职信号",
        description = "登记最后工作日开启离职监控窗口：窗口内行为风险分加倍、挂 DEPARTING 标签；" +
            "重复登记覆盖（每成员一条）。来源 MANUAL（默认）/ HR_CONNECTOR（HR 系统同步语义）"
    )
    @PutMapping("/admv1/risk-profiles/{memberUuid}/departure-signal")
    @RequiresPermission(value = ["tenant:risk_profile:manage"])
    fun upsert(
        @PathVariable memberUuid: String,
        @Valid @RequestBody req: CreateDepartureSignalReq
    ): DepartureSignalResp {
        val entity = departureSignalService.upsert(memberUuid, req)
        return DepartureSignalResp(
            id = entity.uuid ?: "",
            memberId = memberUuid,
            username = null,
            lastWorkingDate = entity.lastWorkingDate ?: throwError(
                ErrorCodeEnum.INVALID_PARAMETER, "最后工作日缺失"
            ),
            source = entity.source,
            note = entity.note,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    @Operation(summary = "查询离职信号")
    @GetMapping("/admv1/risk-profiles/{memberUuid}/departure-signal")
    fun get(@PathVariable memberUuid: String): DepartureSignalResp {
        val entity = departureSignalService.findByMemberUuid(memberUuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "未登记离职信号")
        return DepartureSignalResp(
            id = entity.uuid ?: "",
            memberId = memberUuid,
            username = null,
            lastWorkingDate = entity.lastWorkingDate ?: throwError(
                ErrorCodeEnum.INVALID_PARAMETER, "最后工作日缺失"
            ),
            source = entity.source,
            note = entity.note,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    @Operation(summary = "撤销离职监控", description = "软删信号并摘除 DEPARTING 标签，风险分去掉离职乘数")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/risk-profiles/{memberUuid}/departure-signal")
    @RequiresPermission(value = ["tenant:risk_profile:manage"])
    fun remove(@PathVariable memberUuid: String) {
        departureSignalService.remove(memberUuid)
    }
}
