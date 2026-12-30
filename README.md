# Passwall Rules

[Passwall-Sub-Panel](https://github.com/KazuhaHub/passwall-sub-panel) 官方规则集的维护仓库。
规则在这里改、在这里测、由 CI 发布到 `release` 分支。面板侧的自动取用尚未实现，
目前需要把发布出的文件放进面板的种子目录或手工替换。

## 目录

| 路径 | 内容 |
| --- | --- |
| `rules/default-rules.yaml` | 规则集本体，发布时在它上面加一个 `official` 版本块。面板规则集的格式：`proxy_group_order` 加 `content` 里每行一条 Mihomo 规则 |
| `sources.json` | 来源配置：上游列表各自归到哪个分组、哪些官方地址页自动取用、哪些只做比对 |
| `sources.lock.json` | 上次同步到的上游提交，以及上次从官方取到的网段 |
| `overlay/exclude.list` | 永不从上游导入的规则 |
| `tools/sync.py` | 同步：`official`、`upstream`、`watch` 三种模式 |
| `tools/build.py`、`tools/publish.sh` | 生成并发布规则包 |
| `tests/test_rules.py` | 每次改动都要通过的检查 |

## 规则从哪里来

1. **自己写的**：QUIC / STUN / UDP 策略、`🐧 腾讯`、`📢 苹果推送`、特例域名等。直接改
   `rules/default-rules.yaml`，提 PR。
2. **官方公布的网段**：文件里 `# >>> official:<id>` 到 `# <<< official:<id>` 之间的内容由
   CI 生成，**不要手改**。目前有 Anthropic（入站网段）、Telegram 和 Apple 推送（APNs）。
   块里只放同组的手写规则还没覆盖到的网段。
3. **上游 ACL4SSR**：每个上游列表在文件里有一个 `# @anchor <路径>` 标记，新规则插在标记
   之前。同步只做两件事：加入「目前没有任何规则匹配到」的新条目；删除上游自上次同步以来
   删掉的条目（只动上游列表所在的区段，别处手写的同样规则不受影响）。上游条目若已被现有
   规则匹配到，就不导入。新加的后缀或关键字规则会接住原本落到更靠后的关键字、GEOSITE、
   GEOIP 或兜底规则的主机，这正是加它的目的；每次同步的增删明细都在 PR 正文里。

页面里混有不该使用的网段时用 `ignore` 排除：Apple 的 APNs 页面同时列出整个 `17.0.0.0/8`，
它被排除在外，否则所有 Apple 流量都会进推送分组。只想比对、不想自动取用的页面可以放进
`sources.json` 的 `watch`（目前为空）：页面与规则不一致时 CI 开一个 issue，由人决定。

## 自动化

不需要任何密钥或令牌，全部使用 GitHub Actions 自带的权限。

| 工作流 | 触发 | 做什么 |
| --- | --- | --- |
| `test` | PR、推送到 `main` | 运行检查 |
| `update` / official | 每天 | 取官方网段；有变化且检查通过就直接提交到 `main` 并发布。然后比对 `watch` 页面 |
| `update` / upstream | 每周、或手动触发 | 把上游的变化做成 `sync/upstream` 分支上的 PR，正文列出增删明细。**不自动合并** |
| `publish` | `main` 上 `rules/` 有变化 | 检查通过后把新版本发布到 `release` 分支 |

保护措施：官方地址取不到、内容不完整、取到空列表、一次少掉超过一半或新增超过 8 个网段、
出现比 /16（IPv6 为 /32）更宽或非公网的网段、或与其他分组的网段规则重叠时，任务失败并
保留现有规则，不会发布。核对来源后可在本地加 `--force` 重跑（宽度和重叠两项不可跳过）。由工作流开出的 PR 不会触发 `test`，所以同步时已跑过检查并把结果写在 PR 正文里；
合并后 `publish` 会再跑一遍。

组织设置若不允许工作流开 PR（「Allow GitHub Actions to create and approve pull requests」），
上游同步会改为开一个 issue，里面有一键创建 PR 的链接；由人创建的 PR 会正常触发 `test`。仓库长期没有活动时 GitHub 会停用定时任务，届时在 Actions 页面重新启用即可。

## 发布格式

`release` 分支：

```
v1/index.json                         最新版本的索引
v1/default-rules.yaml                 最新版本
v1/archive/default-rules-<serial>.yaml  每个版本的不可变副本
```

`index.json` 的字段：

| 字段 | 含义 |
| --- | --- |
| `format` | 规则格式代号。面板读它能读懂的那个目录（`v1/`） |
| `serial` | 单调递增的整数，规则每变一次加一 |
| `file` | 该版本的不可变副本，相对 `v1/` |
| `size`、`sha256` | 该文件的字节数与 SHA-256 |
| `content_sha256` | `content` 块的 SHA-256（按 YAML 解析出的字符串：LF 换行，末尾一个换行） |
| `order_sha256` | 分组顺序的 SHA-256（分组名用换行连接） |
| `source_sha256` | 加版本印记之前的源文件的 SHA-256，用来判断规则是否有变化 |
| `proxy_group_order` | 官方的分组顺序 |
| `sources` | 生成时的上游提交与官方来源 |

发布的规则文件比源文件多一个 `official` 块（`serial`、`content_sha256`、`order_sha256`），写明自己是
哪个版本。面板用它判断已安装的规则是否仍是官方原样，定义必须与面板一致，不要手改。

完整性靠 HTTPS 加 `sha256`：先取 `index.json`，再按 `file` 取规则文件并核对摘要。没有签名，
信任等级与直接从本仓库下载相同。

地址：

- `https://raw.githubusercontent.com/KazuhaHub/Passwall-Rules/release/v1/index.json`
- `https://cdn.jsdelivr.net/gh/KazuhaHub/Passwall-Rules@release/v1/index.json`（镜像，有延迟）

规则包不含 `proxy_group_members`、`proxy_group_options` 等部署自己的配置。

## 本地使用

只需要 Python 3，没有第三方依赖。

```bash
python3 -m unittest discover -s tests
```

```bash
python3 tools/sync.py official
```

```bash
python3 tools/sync.py upstream --report sync.md
```

不带 `--write` 只报告、不改文件。

## 新增一个官方来源

在 `sources.json` 的 `official` 里加一项（`id`、`url`、`group`；Markdown 页面可用 `section`
限定二级标题），并在 `rules/default-rules.yaml` 里想要的位置放上一对空的标记：

```
  # >>> official:<id>
  # <<< official:<id>
```

可选项：`whole_lines: true` 只取独占一行的网段，避免把正文里顺带提到的其他网段算进来
（HTML 页面做不到，只能靠 `ignore`）；`ignore` 列出要排除的网段；`allow_overlap` 列出允许
与之重叠的其他分组的规则（APNs 网段本来就落在 `🍎 苹果服务` 的 `17.0.0.0/8` 之内）。

## 许可

规则数据按 CC BY-SA 4.0 发布，改编自 ACL4SSR；脚本按 MIT 发布。详见 [NOTICE.md](NOTICE.md)。
