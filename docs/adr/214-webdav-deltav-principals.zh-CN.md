# ADR-214：WebDAV：完整的 RFC 3253、主体资源、SEARCH 查询模式

[English](214-webdav-deltav-principals.md) | 简体中文

状态：已采纳（2026-12-01）。完成 ADR-213 未做的部分。

## 背景

ADR-213 未做的部分：
- 主体资源；
- RFC 3744 的 `principal-match` 和 `acl-principal-prop-set` 报告；
- RFC 3253 核心之外的部分：工作区、基线、标签、合并、版本化集合，以及其余特性；
- SEARCH 的查询模式发现；
- `LOCK` 的 `Depth: 1`。

## 决定

**`LOCK` 的 `Depth: 1` 仍然拒绝（400）。** RFC 4918 第 9.10.3 节规定 LOCK 不得使用 0 和 infinity 以外的值
（“MUST NOT be used”），支持它会违反标准。

**版本命名空间。** RFC 3253 新增的资源位于 `<prefix>/.webdav/` 下，布局见 `res.rs`：
- `history/` 存放版本历史（`history/<h>`）及其版本（`history/<h>/<n>`）。
- `working/<w>` 存放工作资源。
- `activity/<name>` 存放活动。
- `vcc/<id>` 存放版本控制配置。
- `baseline/<id>/<n>` 存放基线，基线集合在 `.../tree/` 下。

版本的 URL 现在是 `history/<h>/<n>`。`<file>?version=N` 仍可读取文件历史中的第 N 个版本。文件系统中的
`/.webdav` 不出现在列表中，也无法访问。每种资源都报告 `DAV:supported-method-set`、
`DAV:supported-live-property-set` 和 `DAV:supported-report-set`。

**版本模型**（`version.rs`）。
- 历史有自己的 id，不属于任何路径。版本控制资源（VCR）指向一个历史，并记录检入版本、检出基准、合并集和活动。
- 版本有前驱，因此版本构成一棵树；此外还有标签、活动，以及集合版本的绑定（成员名 → 历史）。
- 工作资源、工作区、活动，以及配置和它们的基线，与历史一起保存。
- 删除 VCR 时保留其历史；对历史执行 `DELETE`，在不再被使用时将其删除。
- 整个模型都由 `persist` 保存（状态文件中新增了相应记录）。

**RFC 3253 的各项特性**，都在 `DAV:` 头中声明：
- **version-control、checkout-in-place**（ADR-213），另外：
  - `DAV:expand-property`，适用于所有取值为 href 的属性；
  - CHECKIN 的 `<D:keep-checked-out/>`；
  - 由版本树得出的 `predecessor-set`。
- **version-history**：
  - 带 `DAV:version-set` 和 `DAV:root-version` 的历史资源；
  - VCR 和版本上的 `DAV:version-history`；
  - `REPORT DAV:locate-by-history`；
  - 对历史的 `DELETE`，在仍有 VCR 或工作资源使用它时拒绝（409）。
- **workspace**：
  - `MKWORKSPACE`；
  - `DAV:workspace` 和 `DAV:workspace-checkout-set`；
  - 请求体中带版本的 `VERSION-CONTROL`，在未映射的 URL 上创建一个与该版本共享历史的 VCR。同一工作区内每个
    历史只能有一个 VCR（`DAV:one-version-controlled-resource-per-history-per-workspace`）。
- **update**：`UPDATE` 到某个版本，可按 href 或标签指定。VCR 必须已检入，版本必须属于它的历史。
- **label**：
  - 对版本或 VCR 的检入版本执行 `LABEL`（add、set、remove），带 RFC 规定的前置条件（`must-be-new-label`、
    `label-must-exist`）；
  - `DAV:label-name-set`；
  - GET、HEAD、PROPFIND、CHECKOUT、UPDATE 和 LABEL 上的 `Label` 头。
- **working-resource**：
  - 对版本执行 `CHECKOUT`，或对带 `<D:apply-to-version/>` 或 `Label` 的 VCR 执行 `CHECKOUT`，会创建一个工作
    资源（201 并带 `Location`）；
  - 工作资源接受 `PUT` 和 `PROPPATCH`；
  - 它的 `CHECKIN` 以其基准为前驱生成新版本，随后工作资源消失；`UNCHECKOUT` 或 `DELETE` 丢弃它。
- **merge**：`MERGE` 的源可以是版本、活动或基线，目标是一个 VCR，或某集合下的所有 VCR。
  - 源是目标版本的后代时，更新目标。
  - 源是目标版本的祖先时，目标不变。
  - 源已分叉时，检出目标并把该版本放入 `DAV:merge-set`；下次 CHECKIN 得到两个前驱。`<D:no-checkout/>` 时改为
    拒绝（`DAV:checkout-not-allowed`）。
  - 服务器从不合并内容：`DAV:auto-merge-set` 总是为空。
- **baseline**：
  - 对集合执行 `BASELINE-CONTROL` 会创建一个版本控制配置和基线 1。请求体带基线时，先从该基线填充集合。
  - 对配置先 `CHECKOUT` 再 `CHECKIN` 会记录一个基线：根下每个 VCR 的检入版本。
  - 每个基线都有一个只读的基线集合，提供其中的各个版本。
  - 把根 `UPDATE` 到某个基线时，恢复记录的版本并重建缺失的 VCR；不在基线中的成员保持不动。
  - `REPORT DAV:compare-baseline` 列出 `added-version`、`deleted-version` 和 `changed-version`。
  - 属性：`DAV:version-controlled-configuration`、`DAV:baseline-collection` 和
    `DAV:baseline-controlled-collection`。
- **activity**：
  - 在 `.webdav/activity/` 下执行 `MKACTIVITY`；
  - CHECKOUT 上的 `<D:activity-set>`，会记录到 CHECKIN 生成的版本上；
  - `DAV:activity-version-set` 和 `DAV:activity-checkout-set`；
  - 以活动为源的 `MERGE`，取该活动在每个历史中的最新版本。
- **version-controlled-collection**：对集合执行 `VERSION-CONTROL`。集合的版本记录其受版本控制的成员
  （`DAV:version-controlled-binding-set`），普通成员不记录。`UPDATE` 到某个集合版本时，解绑该版本中没有的受控
  成员，并以其历史的最新版本重建该版本中有的成员。`UNCHECKOUT` 对检出时的版本做同样的事。
- **OPTIONS** 带 `DAV:options` 请求体时，返回 `DAV:version-history-collection-set`、
  `DAV:workspace-collection-set` 和 `DAV:activity-collection-set`。

读取版本命名空间需要根上的 `DAV:read`，修改需要根上的 `DAV:write-content`。读取 `?version=N` 需要该文件上的
`DAV:read`。

**主体资源**（RFC 3744 第 2 节），位于 `<principals>/<name>`。
- `WebDav::directory(Directory)` 定义用户和组。`Directory::user(name, display)` 添加用户，
  `group(name, display, members)` 添加组；成员可以是用户，也可以是其他组。发起请求的用户本身也是主体。
- 主体资源支持 PROPFIND、GET 和 REPORT。属性有 `DAV:principal`（resourcetype）、`displayname`、
  `principal-URL`、`alternate-URI-set`、`group-member-set` 和 `group-membership`。
- `Principal::Group(name)` 的 ACE 匹配组成员，嵌套组的成员也匹配。ACE 中指向组的 `DAV:href` 会被解析为组。
- 报告：
  - `DAV:acl-principal-prop-set`（需要 `read-acl`）；
  - `DAV:principal-match`：在主体集合上用 `DAV:self`，在普通集合上用带 `DAV:owner` 的
    `DAV:principal-property`；
  - `DAV:principal-property-search`：不区分大小写的子串匹配，要求全部条件成立，或用 `test="anyof"` 只要求其一；
  - `DAV:principal-search-property-set`。

**SEARCH 的查询模式**（RFC 5323 第 4 节）。针对 `DAV:basicsearch` 的 `DAV:query-schema-discovery` 请求应答 207，
带 `DAV:basicsearchschema`：各属性（XML Schema 类型、可搜索、可选择、可排序、是否忽略大小写）、
`any-other-property`，以及每个运算符及其操作数。其他语法回 422。

**SEARCH 的区域锁** 现在只覆盖查询指定的范围，不再是整棵树。

## 影响

- DeltaV 客户端可以对 akio 使用工作区、活动、基线、标签和合并。
- 相对 ADR-213 的行为变化：
  - 版本地址是 `/.webdav/history/<h>/<n>`，不再是 `?version=N`；
  - 删除 VCR 后其历史保留；
  - 集合可以纳入版本控制；
  - `DAV` 头列出所有类别。
- 未实现：
  - 分叉控制（`DAV:checkout-fork`、`DAV:checkin-fork`，RFC 允许服务器不实现）；
  - 子活动；
  - 内容合并；
  - 版本化的死属性（属性属于资源本身，不属于其版本）；
  - 带基线请求体的 `MKWORKSPACE`。

## 验证

- 单元测试（43 个）：版本树、标签、工作资源、VCR 共享的历史、基线和工作区，在内存和磁盘上都有测试；ACL 求值
  和主体解析中的组；版本命名空间的路径；整个模型的状态文件往返。
- `tests/deltav.rs`（9 个），通过真实的 HTTP/1.1 连接：
  - 历史和 `expand-property`、`locate-by-history`，以及删除历史；
  - 标签和 `Label` 头，按标签和按 href 的 UPDATE 及其前置条件；
  - 工作资源、带合并集的分叉 MERGE 和双前驱 CHECKIN、后代 MERGE、`apply-to-version`，以及
    `keep-checked-out`；
  - 共享历史的工作区、贯穿检出、检入和 MERGE 的活动，以及 `DAV:options` 请求体；
  - 基线：配置检入、`compare-baseline`、基线集合、UPDATE 到基线，以及从基线执行 BASELINE-CONTROL；
  - 版本化集合：绑定、解绑和重新绑定；
  - 主体和组：组 ACE、principal-property-search、principal-match（`self` 和所有者），以及
    acl-principal-prop-set；
  - 查询模式；
  - 重启后的版本模型。
- ADR-212 和 ADR-213 的 29 个集成测试仍然通过；版本现在有了自己的 URL。
