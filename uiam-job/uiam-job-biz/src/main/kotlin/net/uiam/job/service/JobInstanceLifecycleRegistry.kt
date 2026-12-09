package net.uiam.job.service

import org.springframework.stereotype.Service
import net.uiam.job.job.JobInstanceLifecyclePort

/**
 * 实例生命周期适配器注册表（注册制）：按 kind 路由。
 *
 * 同 kind 多实现 → 启动 fail-fast（配置错误，启动期暴露优于静默错路由）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class JobInstanceLifecycleRegistry(
    ports: List<JobInstanceLifecyclePort>
) {

    private val portsByKind: MutableMap<String, JobInstanceLifecyclePort> = LinkedHashMap()

    init {
        ports.forEach { port ->
            portsByKind[port.kind()]?.let { existing ->
                throw IllegalStateException(
                    "任务实例生命周期适配器 kind 重复注册：${port.kind()}" +
                        "（${existing.javaClass.simpleName} / ${port.javaClass.simpleName}）"
                )
            }
            portsByKind[port.kind()] = port
        }
    }

    open fun findByKind(kind: String): JobInstanceLifecyclePort? = portsByKind[kind]

    open fun registeredKinds(): Set<String> = portsByKind.keys
}
