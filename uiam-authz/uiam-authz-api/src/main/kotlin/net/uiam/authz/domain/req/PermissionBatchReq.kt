package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 空间权限批量导入请求（REST 标准 R3 §1.1 batch 包键形态）。
 *
 * 兼容窗口：裸数组 body（旧形态）由控制器读入后包键转换（见 TenantPermissionController.batchImportPermissions）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class PermissionBatchReq(
    @field:JsonProperty("items")
    val items: List<PermissionCreateReq>
)
