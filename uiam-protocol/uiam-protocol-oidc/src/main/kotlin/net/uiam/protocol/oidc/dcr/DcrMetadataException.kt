package net.uiam.protocol.oidc.dcr

import org.springframework.http.HttpStatus

/**
 * DCR 端点业务异常：由 controller 局部 handler 转成 RFC 7591 §3.2.2 错误体
 * （`{"error","error_description"}`），不落 GlobalExceptionHandler 的 unilibs 形状——
 * 协议端点的错误契约对齐 RFC，客户端（Codex/rmcp 等）按 OAuth 错误码分流。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
class DcrMetadataException(
    /** RFC 7591 / OAuth 错误码：invalid_client_metadata / invalid_redirect_uri / invalid_token / rate_limited */
    val error: String,
    description: String,
    val status: HttpStatus
) : RuntimeException(description)
