# ADR-203：akio-crypto 中使用 OAEP 的 RSA 加密

[English](203-rsa-oaep.md) | 简体中文

状态：已采纳（2026-11-30）。akit 的 A329。

## 背景

akit 的 MySQL 客户端（其 I179）使用 `caching_sha2_password` 和 `sha256_password` 认证。没有 TLS 或
Unix 套接字时，它们的完整认证把与 scramble 异或后的密码用服务器的 RSA 公钥以 OAEP 加密后发送：即 OpenSSL
的 `RSA_PKCS1_OAEP_PADDING`，SHA-1 加 MGF1-SHA-1（MySQL 8.0.5 起客户端也可用 SHA-256）。公钥是服务器发来或
配置指定的 PEM `PUBLIC KEY`（SPKI）。fit 用 Go 的 `rsa.EncryptOAEP(sha1.New(), ...)` 完成。akio-crypto 的
RSA 此前只能签名和验签。

## 决定

- `rsa::PublicKey::encrypt_oaep(hash, msg, label)`：RSAES-OAEP（RFC 8017 §7.1.1），`hash` 同时用于标签的摘要
  和 MGF1（与 Go 的 `EncryptOAEP` 和 OpenSSL 的默认相同），种子来自 akio-crypto 的随机源。支持所有 `HashAlg`
  （SHA-1、SHA-224、SHA-256、SHA-384、SHA-512）。`max_oaep_len(hash)` 给出最长的消息：`k - 2·hLen - 2`，
  更长的报 `Error::InvalidLength`。
- `rsa::PrivateKey::decrypt_oaep(hash, ciphertext, label)`：RFC 8017 §7.1.2。akio-crypto 已有私钥运算（CRT、
  盲化、结果用公钥校验），所以解密也作为公开 API，而不只是测试辅助。所有失败都是 `Error::Verification`。
  填充检查（开头的零字节、标签摘要、`0x01` 之前的零）在整个块上以常数时间进行，最后只判断一次，因此时间和错误
  都不会透露是哪一项检查失败（Manger 攻击）。密文的长度及其小于 `n` 的范围先在公开数据上检查。
- `rsa::PublicKey::from_spki_der`（`rsaEncryption` 密钥；限定为 RSASSA-PSS 的密钥报 `Error::Unsupported`）和
  `from_pem`：取第一个 `PUBLIC KEY`（SPKI）或 `RSA PUBLIC KEY`（PKCS#1）块，跳过其前后的文本。两者都经由已能
  读取这些格式的 `pkey::PublicKey::from_spki_der` 和 `pem`。
- 加密时编码块以 `0x00` 开头，因而小于 `n`，用公开幂运算求其 `e` 次方；耗时只取决于 `n` 和 `e`，与验签相同。

不提供 MGF1 使用与 OAEP 不同散列的形式（Go 的 `EncryptOAEPWithOptions` 的 `MGFHash`）：没有需求。

## 影响

- akit 的 MySQL 客户端升 akio 版本后，可以在明文 TCP 上完成 `caching_sha2_password` 和 `sha256_password`
  的完整认证，并去掉其拒绝。
- akio-crypto 的 RSA 现在能加密和解密，其模块文档、README 和 `HashAlg::Sha1` 的文档随之更新；SHA-1 仍不用于签名。
- 不做基准测试：每次 MySQL 完整认证只做一次公钥运算（一次以 `e` 为指数的模幂，与一次验签相同，README 中已有测量）。

## 验证

- Go：`tests/data/go_rsa_oaep.go` 用固定种子打印 Go 1.27 `rsa.EncryptOAEP` 的 48 个密文（2048、3072、4096 位
  密钥；SHA-1、SHA-256、SHA-384、SHA-512；空与非空标签；空、短和最长的消息）。给定相同种子，akio-crypto 的
  密文逐字节相同，并能解密回原文（`rsa::tests::oaep_matches_go`）。
- Wycheproof `rsa_oaep_2048_sha1_mgf1sha1`、`rsa_oaep_2048_sha256_mgf1sha256`，以及 `rsa_oaep_misc` 中散列相同、
  2048 至 4096 位的组（SHA-1 至 SHA-512）：每个 valid 向量都解密为其消息，每个 invalid 向量都以
  `Error::Verification` 失败，每条消息都能加密再解密回来（`tests/pk_kat.rs`）。
- 单元测试：错误的标签或散列、过短或被改动的密文、以模数为密文、空消息和最长消息、多一个字节的消息；从 SPKI 和
  PKCS#1 PEM 读取密钥，拒绝限定为 PSS 的密钥和 Ed25519 密钥。
- `tools/ct-dudect` 的 `rsa2048-oaep-decrypt-check` 比较在标签摘要处失败与在开头字节处失败的解密耗时：Apple M 系列
  Mac 上 60 秒 93k 次测量，最大 `|t|` 为 1.31（同次运行 `rsa2048-sign-msg` 为 1.60；超过 4.5 算泄漏）。
