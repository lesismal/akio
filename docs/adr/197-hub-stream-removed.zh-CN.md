# ADR-197：hub 告知流的名额已空出

[English](197-hub-stream-removed.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A312。

## 背景

akio-media 的 `Hub` 限制流表的大小（`HubConfig::max_streams`）：流只要还有发布者或订阅者就占一个名额，
包括在还没有发布者的路径上等待（`SubscribeOptions::wait`）的播放者。超过上限后，发布新路径会以
`HubError::Limit` 失败。

akit 的媒体频道向 hub 发布。被已满的 hub 拒绝的频道等待被告知可以再试，从不靠定时器（akit 的规则；fit
每 5 秒重试一次）。原来靠 `on_unpublish` 通知，它在发布者离开时触发。在一直没有发布者的路径上等待的播放者
放弃时空出的名额不会触发任何东西；发布者先于最后一个播放者离开的流也一样：`on_unpublish` 触发时名额仍被
占着。频道于是要等重载或操作员的 start（akit 的决定 043）。

## 决定

`HubConfig::on_stream_removed: Option<PathHook>`：流离开流表（最后的发布者和订阅者都已离开）之后以路径调用，
每个流一次，在它移出流表之后、不持有 hub 的任何锁时调用，因此钩子里可以发布或查询 hub。如果流在释放时只能
用 `try_lock` 取 hub 的锁且发现被占用（锁的顺序是先 hub 后流），移除本来就推迟到定时器上执行，钩子也在那里、
在移除之后执行。

没有新类型：和 `on_unpublish` 一样是 `PathHook`。

## 影响

- 发布者单独离开：先触发 `on_unpublish`，再触发 `on_stream_removed`；发布者离开时还有播放者：此时触发
  `on_unpublish`，最后一个播放者离开时触发 `on_stream_removed`；等待的播放者放弃：只触发 `on_stream_removed`。
- 不设置钩子时没有变化：移除多返回一个 `bool`，多一个分支。
- 测试：`hub::tests::stream_removed_frees_the_slot`（等待的播放者占着唯一的名额，发布被拒绝；播放者离开，
  钩子触发，发布成功；钩子内部可以查询 hub）。
