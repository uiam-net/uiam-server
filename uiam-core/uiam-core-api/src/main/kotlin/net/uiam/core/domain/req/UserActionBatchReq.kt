// package net.uiam.core.domain.req
//
// import com.fasterxml.jackson.annotation.JsonProperty
//
// import jakarta.validation.constraints.NotEmpty
//
// /**
//  * 批量用户操作请求
//  *
//  * @author UIAM Team
//  */
// data class UserActionBatchReq(
//     /** 用户ID列表 */
//     @field:NotEmpty(message = "用户ID列表不能为空")
//     @field:JsonProperty("user_ids")
//     val userIds: List<String>
// )
//
// /**
//  * 批量更新用户状态请求
//  *
//  * @author UIAM Team
//  */
// data class BatchUpdateUserStatusReq(
//     /** 用户ID列表 */
//     @field:NotEmpty(message = "用户ID列表不能为空")
//     @field:JsonProperty("user_ids")
//     val userIds: List<String>,
//
//     /** 目标状态（0-禁用，1-启用） */
//     @field:JsonProperty("status")
//     val status: Int
// )
