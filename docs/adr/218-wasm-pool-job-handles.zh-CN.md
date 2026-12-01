# ADR-218：单独停止 WebAssembly 实例池中的一个作业

[English](218-wasm-pool-job-handles.md) | 简体中文

状态：已采纳（2026-12-01）。回应 akit 的请求 A327（akit I172）。修订 ADR-125 第 4 节。

## 背景

`InstancePool` 给每个作业的预算由池的调用截止时间和作业所在槽位的中断组成。这个中断只有 `close` 会触发，
一触发就停掉所有正在运行的作业，调用方没有办法只停一个作业。

akit 的 sync 插件需要这一点。fit 在 Go 的 context 下运行每次 sync 插件调用：流水线停止时取消 context，
wazero 立即停下 guest。在 akit 中，流水线停止时只是不再等待调用；如果 guest 只做计算、不调用宿主，它会一直
运行到截止时间（连接器默认 30 秒），在此之前一直占着它的实例。

有两种做法：

1. `submit` 返回一个能中断该作业的句柄。
2. `Budget` 接受多个中断，作业在池的中断之外再加上自己的。

第二种要改动 `Budget` 及其计量器，而每次调用都要用到它们；还要由调用方自己创建中断并传进作业；而且它够不到
尚未开始的作业。

## 决策

1. **`submit` 和 `submit_to` 返回 `Result<JobHandle, Refused<J, D>>`。** 原先返回 `Result<(), …>`。每个被接受的
   作业有自己的中断（由其队列项和句柄持有）和一个编号。`JobHandle` 实现 `Clone`、`Send` 和 `Sync`，它对池持有
   `Weak`，因此可以比池活得更久。丢弃它不改变任何东西。
2. **`JobHandle::interrupt` 只停止这一个作业。**
   - 它先触发该作业的中断。
   - 然后在池的队列中查找该作业，若仍在队列中就取出。这时它的完成回调在调用方线程上得到新的
     `JobError::Interrupted`，`PoolStats::withdrawn` 计数加一。
   - 已在运行的作业的调用预算中带着这个中断：调用在一个指令片内以 `Trap::Interrupted` 陷入，实例像任何陷入
     之后一样被重建，`TrapStats::interrupted` 计数加一。
   - 中断触发后、句柄来得及撤回之前就被取出队列的作业，不会运行，而是以 `Interrupted` 失败。
   - 已经结束的作业不受影响：中断属于该作业，实例的下一个作业看不到它。
3. **`close` 仍会中断所有正在运行的作业。** 每个槽位记录正在运行的作业的中断，`close` 除了触发槽位自己的中断，
   也触发这个中断。槽位的中断现在只用于实例的创建（`init_timeout`、`on_start`）。
4. **`Pooled::budget` 由作业的中断和截止时间组成。** 会等待并查看预算的宿主函数同样能看到这个中断。

代价是：每个被接受的作业多一次小分配（作业的 `Arc<AtomicBool>`），句柄多一次 `Weak` 计数递增，还要从池的锁
（`submit` 本来就持有）取一个编号。作业和它的完成回调本来就已装箱。撤回一个等待中的作业要在池的锁内扫描队列，
而队列是有界的（`queue`、`instance_queue`）。计量器每个指令片的检查不变，仍只读一个中断。

## 影响

- akit 的 `SyncPool::run_many` 可以在流水线的 `Ctx` 结束时中断正在进行的调用。这样，无论 guest 在做什么，
  停止中的流水线都会立即释放插件的实例。这对应 fit 的 `TestSyncABICancel`。
- `submit` 和 `submit_to` 的成功类型从 `()` 变为 `JobHandle`。使用 `?`、`unwrap`、`expect` 或 `if let Err`
  的调用方照常编译，匹配 `Ok(())` 的调用方需要修改。akio-wasm 仍处于实验阶段（ADR-125），因此按
  `docs/api-stability.zh-CN.md` 这不算破坏性变更。
- `JobError` 和 `PoolStats` 带 `#[non_exhaustive]`，新的 `Interrupted` 变体和 `withdrawn` 计数器都属于新增。
- 测试，在 `crates/akio-wasm/tests/pool.rs` 中：
  - `a_job_handle_interrupts_its_running_job_alone`：一个空转的 guest（截止时间很远）被它的句柄停下；同时在
    另一个实例上运行的作业不受影响，那个实例保留其内存；被中断的实例被重建，并继续服务之后的作业。
  - `a_job_handle_takes_its_waiting_job_out_unrun`：在共享队列和实例自己的队列中等待的作业立即以 `Interrupted`
    交还，从未运行；在作业结束后或池被丢弃后使用句柄，不改变任何东西。
  - 已有的 `closing_hands_queued_jobs_back_and_interrupts_the_running_one` 验证 `close` 仍能通过作业自己的中断
    停下正在运行的作业。
