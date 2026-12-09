package net.uiam.server.e2e.support

import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 断言响应是 problem+json（RFC 9457）且 HTTP 状态、业务码符合预期。
 *
 * 全部对外错误都走同一出口（API 契约约定 §十三）：安全链拒绝、过滤器拒绝、
 * 控制器业务失败形状一致。信封字段完整性另见 [assertProblemEnvelope]。
 */
fun E2eHttpClient.Resp.assertProblem(json: E2eJson, status: Int, code: String, scene: String) {
    assertEquals(status, this.status, "$scene 应返回 $status，实际=${this.status} body=$body")
    val contentType = headers.firstValue("Content-Type").orElse("")
    assertTrue(
        contentType.contains("application/problem+json", ignoreCase = true),
        "$scene 的 $status 应为 application/problem+json，实际=$contentType body=$body",
    )
    assertEquals(code, problemCode(json), "$scene 的业务码应为 $code，实际 body=$body")
}

/**
 * problem+json 信封必带字段（API 契约约定 §十三：`{type,title,status,detail,instance,code,timestamp,…}`）。
 *
 * `instance` 只在请求带 trace id 时出现（`<uri>#<traceId>`，库出口约定），不列为必带。
 */
fun E2eHttpClient.Resp.assertProblemEnvelope(json: E2eJson, scene: String) {
    val body = json.parse(body)
    listOf("type", "title", "status", "detail", "code", "timestamp").forEach { field ->
        assertTrue(body.get(field)?.isValueNode == true, "$scene 的 problem 信封缺字段 $field，实际 body=${this.body}")
    }
    // 状态字段与 HTTP 状态一致、code 与业务码一致
    assertEquals(status, body.text("status").toInt(), "$scene 的 problem.status 应等于 HTTP 状态，实际 body=${body}")
    assertTrue(body.text("type").startsWith("/errors/"), "$scene 的 problem.type 应为 /errors/<code>，实际 body=${body}")
}
