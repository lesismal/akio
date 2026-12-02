# ADR-232：供网关处理器使用的 akio-webdav

[English](232-webdav-gateway-options.md) | 简体中文

状态：已采纳（2026-12-03）。akio-webdav；akit A333（akit 的 `webdav` 处理器，对应 fit 的 I237-I241）。

## 背景

akit 像 fit 一样通过 WebDAV 提供目录：处理器位于路由中间件之后，磁盘工作在有界线程池上，共享可以只读，
名字可以隐藏，客户端能让它占用的资源有上限，锁以中间件放行的用户的名义持有，锁在重载后依然存在且同一
目录的每条路由都能看到，Admin API 可以列出和删除锁，统计上传，多个实例经 Redis 共享锁。fib 的
`webdav.Handler` 有这些字段（fib A105-A109），akio-webdav 一个都没有：它的请求跑在引擎的逻辑池上、
等待没有上限，锁是私有的表，状态随一个 `WebDav` 值生灭，并且总是提供访问控制、版本控制和 `SEARCH`。

## 决定

`WebDav` 新增以下构造方法，默认都关闭，按原方式构建的服务器行为不变：

- `pool(Arc<akio_pool::Pool>, wait)`：每个请求的文件系统工作（包括 `PUT` 后续的写入）都在这个池上运行。
  队列满时立即答 503；在 `wait` 内没被接手的请求届时答 503 并带 `Retry-After`，由 `Detached::deadline`
  （akio-http 的定时器，akio-webdav 不自建线程）完成。接手之后，工作按文件系统需要的时间运行。
  `on_refused(f)` 在每个这样的 503 时被调用。
- `read_only(true)`：只服务 `OPTIONS`、`GET`、`HEAD`、`PROPFIND`，其余方法在查任何东西之前答 405；
  `OPTIONS` 回 `DAV: 1`，Finder 和资源管理器据此只读挂载。
- `hide(f)`：路径含被隐藏的段时答 404，`COPY`/`MOVE` 到这样的路径答 403，`PROPFIND`、`SEARCH` 和
  目录列表不列出它们；删除、复制、移动它们所在的集合时会一并带上。
- `listing(false)`：对集合的 `GET` 答 403。
- `max_xml_bytes(n)`：除 `PUT` 外任何方法的请求体超过 `n` 答 413。此时请求体以流方式接收
  （`BodyMode::Stream`），由 `limit_body` 限制、由服务器自行汇集，因为缓冲模式的请求体在服务看到之前
  已整体读完。
- `max_propfind_responses(n)`：超过 `n` 个资源时，多状态响应以对请求 URL 的 507 结束，与 fib 和 Apache
  一致；遍历在此停止。
- `extensions(false)`：只提供 RFC 4918 的 1、2 类：其他方法 405，`<prefix>/.webdav/` 404，`?version=`
  当作普通查询，`OPTIONS` 回 `DAV: 1, 2`。
- `principal(f)`：在 I/O 线程上从 `Context` 读取用户（中间件的 `set_local`），用于没有设置
  `authenticate` 的情况。每把锁记录持有它的用户（`Lock::principal`）。锁令牌只在其用户的请求中算作已提交
  （RFC 4918 第 6.4 节）：别人的修改答 423，别人的 `UNLOCK` 或刷新答 403。设置了 `authenticate` 时也是
  如此，此前并非如此：这是一个修复。
- `on_put(f)`：每个走到写入器的 `PUT` 结束时调用一次，给出路径、已接收的字节数和结束时的错误（文件系统的
  错误；超过 `max_put_bytes` 为 `FileTooLarge`；客户端在请求体中途离开为 `UnexpectedEof`，在上传对象被
  释放时发现）。
- 公开的 `LockSystem` trait（`lock`、`refresh`、`unlock`、`get`、`covering`、`check`、`remove_tree`），
  以及 `Lock`、`NewLock`（及供自建锁系统测试用的 `NewLock::new`）、`LockError`（`Conflict`、`Locked`、`TooManyLocks`、`Unavailable`）。
  `MemLocks` 是内存实现，提供 `new(max)`、`set_max`、`len`、`list` 和 `remove(token)`。
  `lock_system(Arc<dyn LockSystem>)` 和 `mem_locks(Arc<MemLocks>)` 指定锁系统；`TooManyLocks` 和
  `Unavailable` 答 503 并带 `Retry-After`，锁不可达期间 `GET` 和 `PROPFIND` 照常服务、不显示锁。
  `check_locks` 和 `new_token` 帮助自建的锁系统按 `MemLocks` 的方式检查。
- `state()` / `with_state(DavState)`：锁、死属性、ACL 与所有者、版本、持久化的状态文件和区域占用，
  与同一文件系统上的另一个 `WebDav` 共享：为新配置构建的服务器接管旧服务器的状态，同一目录上的两条路由
  如同一个服务器。

状态文件的 `lock` 行增加第九个字段：持有者；八个字段的旧行照旧读取。`persist` 只保存 `MemLocks` 的锁。

## 影响

- akit 的处理器一一对应 fit 的参数，不需要包裹 akio-webdav 的工作。
- 在指定池上的请求最多等待 `wait`。请求被答 503 时已入队的任务会占着队列位置，直到工作线程取到它并发现
  请求已不在；文件系统卡住时队列会被占满，之后的请求立即被拒，这正是需要的上限。
- `max_xml_bytes` 让所有方法的请求体都以流方式接收，由服务器自行汇集，代价是一次复制，与缓冲路径相同。
- 持有者检查改变了设置 `authenticate` 的服务器的行为：其他用户发来的令牌不再通过。这是 RFC 4918 的要求。

## 更新（2026-12-03）

akio-webdav 的每个 503 都带 `Retry-After: 1`，同 fib 的处理器：最初超过池等待上限的请求给出的是等待的秒数，
相当于让客户端在磁盘让请求等待了多久就离开多久。`NewLock::new` 构造交给锁系统的请求，供 crate 之外的锁系统测试
使用（akit 的 Redis 锁与 `MemLocks` 对照检查）。

## 测试

`tests/gateway.rs`：`read_only`、`hidden_names`、`no_listing`、`bounded_xml_and_propfind`、
`bounded_locks`、`locks_belong_to_their_user`、`rfc4918_alone`、
`a_held_pool_answers_503_past_the_wait`（工作线程被占住，排队的请求在等待期满时得到答复，队列满时立即
答复，`PUT` 被拒）、`the_put_hook`（完整、超限、中途断开）、`shared_state`（通过第二个服务器看到锁和死
属性）、`a_lock_system_out_of_reach`（修改和 `LOCK` 答 503 并带 `Retry-After`，读照常，恢复后锁仍有效）。
单元测试：有上限的 `MemLocks`、经 trait 的冲突与检查、带持有者的状态文件往返。
