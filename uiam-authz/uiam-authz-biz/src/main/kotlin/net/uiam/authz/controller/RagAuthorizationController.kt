package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.domain.rag.RagFilterDocumentsReq
import net.uiam.authz.domain.rag.RagFilterDocumentsResp
import net.uiam.authz.domain.rag.RagSearchFilterReq
import net.uiam.authz.domain.rag.RagSearchFilterResp
import net.uiam.authz.service.impl.RagAuthorizationService

@RestController
@RequestMapping("/v1/authz/rag")
@Tag(name = "RAG Authorization", description = "RAG / 知识库 Pre-filter 谓词下推与 Post-filter 批量裁剪双接口")
class RagAuthorizationController(
    private val ragAuthorizationService: RagAuthorizationService
) {
    @PostMapping("/search-filter")
    @Operation(summary = "Pre-filter：生成向量库检索安全过滤谓词")
    fun searchFilter(@Valid @RequestBody(required = false) req: RagSearchFilterReq?): RagSearchFilterResp =
        ragAuthorizationService.buildSearchFilter(req ?: RagSearchFilterReq())

    @PostMapping("/filter-documents")
    @Operation(summary = "Post-filter：对召回候选文档批量权限裁剪")
    fun filterDocuments(@Valid @RequestBody req: RagFilterDocumentsReq): RagFilterDocumentsResp =
        ragAuthorizationService.filterDocuments(req)
}
