# ADR-199：种子的顺序下载，以及每个文件已有的字节数

[English](199-bittorrent-sequential.md) | 简体中文

状态：已接受（2026-11-29）。akit 的 A320。

## 背景

fit 的客户端可按要求顺序下载种子的分片（fib 的 `Torrent.SetSequential`，保存在 `torrents.json`），
其管理 API 列出每个文件已有的字节数（fib 的 `File.BytesCompleted`）。ADR-196 给了 akio-bittorrent
一个先请求所读分片的 `Reader` 和文件优先级（akit 的 A287），但其余分片仍按最稀有优先选取，调用方
只能读到种子有多少个分片（`TorrentStats::pieces_have`），不知道是哪些。

## 决定

- `Torrent::set_sequential(bool)`、`Torrent::is_sequential()` 和 `AddOptions::sequential`。选片保留
  原有级别（读取等待的分片、读取器的预读、高优先级文件、普通文件）；顺序下载时，最高级别的分片按顺序
  选取，进行中的分片也按顺序，取代最稀有优先。web seed 同样取最高级别中第一个空闲分片。被 choke 时仍会
  取对方允许的 allowed-fast 分片（BEP 6），不论位置：它们没有代价，对方也不给别的。开关时立即向所有
  peer 重新请求块。
- 不写入续传数据：akit 像 fit 一样把它与种子的设置一起保存，在添加时设置。
- `Torrent::pieces() -> Vec<bool>` 给出已有的分片，`Torrent::file_progress() -> Vec<u64>` 给出每个
  文件在已有且校验过的分片中的字节数，按 `Info::files` 的顺序（与该列表一样包含填充文件）。info 字典
  到达前两者都为空。两个文件共享的分片对两者都计入，各计自己那部分字节。

## 影响

- akit 的管理 API 在添加和 PATCH 时接受 `sequential`，不再返回 501；文件列表给出每个文件的 `completed`。
- 顺序下载时，有很多 peer 的种子在群体中分发分片的效果变差：与 fib 一样由调用方选择。
- 关闭时没有新开销：每次选片多读一个 `bool`。`file_progress` 每次调用在种子锁下遍历各文件的分片。
