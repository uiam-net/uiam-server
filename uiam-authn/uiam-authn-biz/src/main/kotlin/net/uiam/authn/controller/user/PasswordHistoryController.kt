package net.uiam.authn.controller.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.entity.PasswordHistoryEntity
import net.uiam.authn.service.impl.PasswordHistoryServiceImpl
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import java.time.OffsetDateTime

/**
 * 密码历史 Controller（管理与查询）
 *
 * 说明：密码历史主要由 [PasswordHistoryServiceImpl] 在改密/重置流程中自动记录，
 * 此 Controller 提供查询与管理端校验接口。identityId 一律用 uuid 定位。
 *
 * @author UIAM Team
 */
@Tag(name = "🔑 密码历史", description = "密码历史记录与重复校验")
@RestController
class PasswordHistoryController(
    private val service: PasswordHistoryServiceImpl,
    private val identityRepository: IdentityRepository,
) {

    @Operation(summary = "查询用户密码历史（元数据，不含哈希）")
    @GetMapping("/admv1/password-histories/{identityId}")
    fun list(@PathVariable identityId: String): PageResult<PasswordHistoryResp> =
        service.list(requireIdentityInternalId(identityId)).map { it.toResp(identityId) }.toPageAll()

    @Operation(summary = "校验新密码是否与历史重复")
    @PostMapping("/admv1/password-histories/check")
    @RequiresPermission(value = ["tenant:user:reset_password"])
    fun check(
        @RequestParam identityId: String,
        @RequestParam historyCount: Int = 5,
        @RequestBody body: CheckPasswordReq
    ): CheckPasswordResp {
        val reused = service.isReused(body.password, requireIdentityInternalId(identityId), historyCount)
        return CheckPasswordResp(reused = reused, passed = !reused)
    }

    private fun requireIdentityInternalId(uuid: String): Long =
        identityRepository.findIdentityByUuid(uuid)?.id
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "身份不存在: $uuid")
}

data class CheckPasswordReq(val password: String)

data class CheckPasswordResp(
    val reused: Boolean,
    val passed: Boolean
)

data class PasswordHistoryResp(
    val uuid: String?,
    /** 所属身份 uuid */
    val identityId: String?,
    val algorithm: String,
    val changedBy: String?,
    val changeReason: String,
    val createdAt: OffsetDateTime?
)

fun PasswordHistoryEntity.toResp(identityUuid: String): PasswordHistoryResp = PasswordHistoryResp(
    uuid = uuid,
    identityId = identityUuid,
    algorithm = algorithm,
    changedBy = changedBy,
    changeReason = changeReason,
    createdAt = createdAt
)
