package net.uiam.job.job

/**
 * 任务实例生命周期适配器（注册制）：域声明自己支持的实例动词。
 *
 * 中心按 kind 路由到本 Port；同 kind 多实现 → 启动 fail-fast。
 * 三个生命周期方法默认抛 [UnsupportedOperationException]——域只覆写
 * 自己支持的动词，未支持的动词 console 收 400。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface JobInstanceLifecyclePort {

    /** job_instances.kind 原值（本适配器承接的实例种类） */
    fun kind(): String

    /** 取消实例（默认不支持） */
    fun cancel(instanceUuid: String, operator: String) {
        throw UnsupportedOperationException("该类型实例暂不支持取消")
    }

    /** 暂停实例（默认不支持） */
    fun pause(instanceUuid: String, operator: String) {
        throw UnsupportedOperationException("该类型实例暂不支持暂停")
    }

    /** 恢复实例（默认不支持） */
    fun resume(instanceUuid: String, operator: String) {
        throw UnsupportedOperationException("该类型实例暂不支持恢复")
    }
}
