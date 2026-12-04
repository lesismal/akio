# ADR-241：暂停后第一帧的 FEC 保护

[English](241-fec-after-a-pause.md) | 简体中文

状态：已采纳（2026-12-04）。akio-rtp 的 `ProtectionPolicy`，akio-webrtc 的发送流；akit
decisions-pending 第 68 行。

## 背景

发送流的 FEC 保护按 libwebrtc 的策略评估（ADR-073）：最近 10 s 的丢包最大值，以及流在最近一秒的
帧，由此得出帧率和每帧比特数。akio-webrtc 在收到接收端报告（且上次报告后有包发出）时评估，也在
发帧时、距上次评估已满一秒时评估。

最近一秒没有发帧的流没有每帧比特数。启用 NACK 时，libwebrtc 的混合模式在 RTT 低于 200 ms 时对小于
400 / 700 / 1000 字节的帧关闭 FEC，所以暂停中的流得到的保护是 0。`policy_measures_the_stream` 有意
断言这一点：空闲的流没有可保护的东西。但暂停超过一秒后的第一帧发现上次评估已经过期，于是按流当时
的状态评估：空闲，没有 FEC。这一帧和其后一秒内的帧都在无保护状态下发出，而片刻之前这条链路的丢包
还要求保护。暂停期间、距最后一帧超过一秒才到的报告也会造成同样的结果。

## 决定

- **`ProtectionPolicy::resumed_protection(now)`**：按流最后一帧之前一秒的帧（即流运行时的样子）
  测量保护，丢包取 `now` 时的值。流在运行时它等于 `protection(now)`。
  `ProtectionPolicy::last_frame` 给出最后一帧的发送时间。
- **akio-webrtc**：间隔超过一秒（`FEC_EVALUATION`）之后的第一帧，不论上次评估多久之前，都用
  `resumed_protection` 评估，再像以前一样限制在配置的范围内。之后的评估（一秒后，或收到报告时）
  按流当前的运行状态测量。

`protection(now)` 不变：空闲的流仍然得到 0，所以暂停期间的报告仍会关闭 FEC，
`policy_measures_the_stream` 的空闲流为 0 的断言保留。丢包不会超过其 10 s 被沿用：丢包过期后才恢复
的流得到无丢包时的保护。

## 影响

- 测试：`a_stream_resuming_after_a_pause_is_measured_as_it_ran`（akio-rtp：空闲为 0；恢复时为原来的
  值；超过丢包的 10 s 为 0；运行中和没有帧时与 `protection` 相同），以及
  `fec_protects_the_first_frame_after_a_pause`（akio-webrtc：NACK，RTT 约 60 ms，15% 丢包；2 s
  无帧之后，下一帧的保护原先为 0，现在大于 0，暂停后那一组帧带 FEC 发出）。
- 暂停后发生变化的流（码率降低、分辨率改变）最多沿用旧的保护一秒，直到下一次评估重新测量。
- 本改动关闭 akit decisions-pending 第 68 行；该行在 akit 的 pin 移动时划掉。
