package net.uiam.job.service

import org.springframework.context.ApplicationContext
import org.springframework.stereotype.Service
import tech.zhenbei.unilibs.job.core.handler.JobHandler

/**
 * 执行器目录：本进程 getBeansOfType(JobHandler) 发现的全部执行器。
 *
 * 是 console 新建/触发下拉的数据源，也是定义列表 handlerMissing 投影的判定源。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class JobHandlerCatalogService(
    private val applicationContext: ApplicationContext
) {

    /** bean 名集合（= handler_name 正本键） */
    open fun beanNames(): Set<String> =
        applicationContext.getBeansOfType(JobHandler::class.java).keys

    /** 执行器目录（bean 名 + 实现类简单名） */
    open fun list(): List<CatalogItem> =
        applicationContext.getBeansOfType(JobHandler::class.java).entries
            .map { (beanName, handler) ->
                CatalogItem(
                    beanName = beanName,
                    simpleClassName = handler.javaClass.simpleName,
                    displayName = null,
                )
            }
            .sortedBy { it.beanName }

    data class CatalogItem(
        val beanName: String,
        val simpleClassName: String,
        val displayName: String?,
    )
}
