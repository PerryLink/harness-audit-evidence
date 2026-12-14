# Harness Audit Evidence

**v0.1 — 公开 RFC 与本地 CLI 预览。** 未发布到 npm；没有客户或设计伙伴试点。
仅靠合成样本不能证明已满足设计中的产品预览门槛。

> **不是审计意见、认证或合规结论。** 它不是企业可用产品，而是一个原型证据编译器。
>
> **独立且非官方。** 与 DeepSeek 无关联，未获其赞助或背书。

[English](README.md) · [格式规范](docs/SPEC.md) · [非声明](docs/NON-CLAIMS.md) ·
[零内容](docs/ZERO-CONTENT.md) · [留存](docs/RETENTION.md) ·
[控制映射](docs/MAPPING.md) · [安全](SECURITY.md)

## 它是什么

Harness Audit Evidence 把只读的 DSH 执行材料与 dsh-ee 控制面审计材料编译为可离线验证的
证据包：

- 从 DSH 会话 JSONL、保存的 dsh-ee `audit.view` 响应、dsh-audit-log 形式的 JSONL 和主机
  快照中规范化元数据与摘要事件；
- SHA-256 哈希链与 Merkle 根、绑定派生件的 manifest，以及可选的本地 Ed25519 或
  HMAC-SHA-256 签名；
- 默认零内容采集；`redact` 生成新的、重新封链并重新签名的派生包；
- ECS 风格与 OTLP 风格的派生导出；
- 面向等保 2.0 三级、ISO/IEC 27001:2022 和 SOC 2 Trust Services Criteria 的证据覆盖
  映射模板（只做映射）。

它是证据编译器，不是新的主机采集代理；不重写 dsh-ee 控制面，也不需要 dsh-ee 维护者
角色。来源始终只读，缺口在 coverage 中声明，不用推断补齐。

## 它不是什么

- 不是审计/法律意见、认证、鉴证或合规结论，不能说明某个控制要求已经满足。
- 不是企业可用服务；没有客户试点；公开预览门槛未满足。
- 不是 SIEM、DLP、WORM 存储、备份、KMS/TSA 或端点代理。
- 不是完整主机审计：dsh-ee 只覆盖控制面，DSH 会话日志也不包含全部主机行为。
- 不证明来源记录完整或真实，只对只读来源中的内容做规范化、封链与可复算。
- 不保证签名者身份或不可否认性；本地签名只证明签时持有私钥。

完整列表见 [docs/NON-CLAIMS.md](docs/NON-CLAIMS.md)。

## 支持的来源与当前边界

| 来源 | v0.1 输入 | 说明 |
|---|---|---|
| dsh-ee 控制面审计 | 保存为文件的 `GET /api/admin/audit` 响应（`{"logs":[...]}` 或数组） | 只读；由操作者用仅含 `audit.view` 权限的账号/令牌导出。本预览**不**实现实时 HTTP 分页、令牌处理或数据库访问。IP、client、token id、target 与 detail 值不复制；target/detail 只保留摘要。 |
| DSH 会话日志 | 第 4 代 JSONL，明文或 Zstandard 帧拼接；当前 `type/seq/time/data` 信封 | 不支持的世代直接拒绝，不猜测旧编码。只规范化审计相关事件类型；其他类型计入 coverage 缺口。旧世代需先用 DSH 迁移。 |
| dsh-audit-log | 带 `prev`/`hash` 源链与 `detailHash` 的 JSONL；合成夹具格式在规范中说明 | 导入前校验源链。接入真实日志前，必须按所选发布版本确认 dsh-audit-log 的真实哈希算法。未处理 `.state.json` 锚点/裁剪。 |
| 主机快照 | 操作者提供的 JSON：`captured_at`、`plugins`、`credentials`、`upload`、`sandbox` | 仅点时间观察；不爬取 DSH_HOME，不做前后 diff。不能证明安装或逐次凭证使用。 |

本预览未实现：os-trace、approval-ledger、dsh-observe、实时 dsh-ee 拉取、OTLP/SIEM 推送、
IdP/MFA 证据、远程 KMS/TSA、DLP、WORM、对象锁、按日留存分段与 tombstone。详见
[docs/RETENTION.md](docs/RETENTION.md)。

## 默认零内容采集

唯一采集模式是零内容。prompt、用户/助手消息、工具参数与结果、命令文本、审批理由、
凭证值、dsh-ee `detail`/target 值、dsh-ee IP/client 字符串以及 DSH 会话头 `cwd`/
`agentPreset` 都不复制。元数据会复制；需要内容摘要时只保留 SHA-256 摘要。

这是尽力而为的元数据策略，不是数据丢失防护产品。元数据和低熵摘要仍可能敏感，见
[docs/ZERO-CONTENT.md](docs/ZERO-CONTENT.md)。

## 验证边界

`hae verify` 检查 manifest 与 seal 的绑定、精确的派生件哈希/大小、事件 schema、
顺序/前序/哈希链与 Merkle 根、redaction/coverage 计数、seal 签名，并可选检查源文件及
逐记录源哈希（`--check-sources`）。

验证成功只说明：证据仍匹配 pack/redact 产生的链；派生件仍匹配 manifest；在提供或固定
密钥时，seal 签名对该密钥有效。它不说明来源系统完整或真实；如果只使用内嵌公钥，也不能
证明签名者身份；不能阻止整包删除或换密钥重签；脱敏后的元数据也未必没有个人信息。

篡改是正常的验证结果：退出码 1 并报告 `firstBad`。未签名包默认失败；`--allow-unsigned`
只用于调试。缺少 HMAC 密钥时退出码为 2。

## 快速开始

在本 checkout 中：

```sh
# 验证合成样本，并重新读取源文件。
node src/cli.js verify samples/mini-pack --check-sources --source-base samples

# 在密封包之外生成派生映射报告。
node src/cli.js map --pack samples/mini-pack --standard ens-l3 --out /tmp/hae-map

# 创建带新 Ed25519 密钥、配置与默认策略的本地工作区。
node src/cli.js init demo

# 编辑 demo/hae.config.json 加入只读来源后，封包到不存在的目录。
# 也可在命令行指定来源；--source 会替换配置中的来源。
node src/cli.js pack --config demo/hae.config.json \
  --source dsh-session=samples/inputs/dsh-session.jsonl \
  --out demo/pack

node src/cli.js verify demo/pack --json
node src/cli.js redact demo/pack --out demo/pack-redacted --config demo/hae.config.json
node src/cli.js map --pack demo/pack-redacted --standard soc2 --out demo/map --config demo/hae.config.json
```

命令：

| 命令 | 作用 |
|---|---|
| `hae init [dir] [--key-type ed25519|hmac-sha256]` | 创建配置、默认策略与本地密钥；拒绝覆盖已初始化目录。 |
| `hae pack` | 规范化来源、封链、签封并写入新包。支持 `--config`、`--source`、`--from`、`--to`、`--out`、`--ecs`、`--otel`、`--key`、`--no-sign`、`--allow-missing-source`、`--id`、`--now`、`--retention-days`。 |
| `hae verify <pack>` | 离线验证；`--json`、`--key`、`--config`、`--fingerprint`、`--allow-unsigned`、`--check-sources`、`--source-base`。 |
| `hae redact <pack> --out <new>` | 按策略生成派生包并重新封链、重新签名；目标必须不存在。`--policy <id|file>`、`--key`、`--config`、`--id`、`--now`。 |
| `hae map --pack <pack>` | 把 `controls.csv`、`report.html`、`map.json` 写到独立目录；`--standard ens-l3|iso27001|soc2` 或 `--template <file>`。 |

verify/map 退出码：`0` 正常，`1` 完整性问题，`2` 用法或无法验证。

默认签名算法是 Ed25519；`init --key-type hmac-sha256` 创建共享密钥工作区，验证时需要
`--key` 或 `--config`。外部密钥用 `--key <file>`。

`samples/example-keys/` 下是用于合成样本的**公开示例密钥**，不是秘密，绝不可用于真实包。

## 包内容

密封包包含 `manifest.json`、`evidence.jsonl`、`seal.json`、`redaction.json`、
`coverage.json`，以及可选的 `ecs.jsonl`/`otel.jsonl`。映射报告在包外。
`hae redact` 永不改写原包；派生包带原 manifest、seal、证据与链头的 `derived_from` 哈希。
字段、哈希输入、来源、导出与验证规则见 [docs/SPEC.md](docs/SPEC.md)。

## 导出与控制映射

- `--ecs`/`--otel` 生成由 manifest 约束的派生件。ECS 类别映射是近似值，接入 SIEM 前需
  按目标 ECS 版本校验。v0.1 不主动联网推送，也不把 DSH 可选 OTel 上传当作证据来源。
- `hae map` 仅输出证据覆盖标签（`satisfied`、`partial`、`not-covered`），并带明确声明。
  映射文字为原创 CC-BY-4.0，只含编号与短释义，不给合规结论。详见
  [docs/MAPPING.md](docs/MAPPING.md)。

## 留存

manifest 记录 `retention_days`，截断/编辑可由 seal 发现并作为验证失败报告。按日分段、
tombstone 与外锚已在文档中设计，但 v0.1 未实现。没有 WORM、备份或自动删除。详见
[docs/RETENTION.md](docs/RETENTION.md)。

## 项目状态与非产品发布

这是公开的 RFC/CLI 预览：不发布 npm，也没有客户试点。设计中的产品预览门槛
（设计伙伴/LOI、只读 `audit.view` 账号、真实 DSH/dsh-ee 实验环境、隐私/许可/安全复核）
不能仅靠合成样本满足。

Plugin Evidence Exchange 负责“安装之前”的插件证据；本项目负责“运行之后”的执行证据。
两者独立，不互相复制。

## 测试

```sh
npm test
```

测试只使用临时目录与合成数据，覆盖 pack/verify、链/顺序/签名篡改检测、源文件重读、
缺失来源与缺失事件、HMAC/未签名包、Ed25519 密钥固定、脱敏、映射、压缩会话解码以及
CLI 退出码。

## 许可

代码、CLI、库与测试：Apache-2.0（`LICENSE`）。schema、映射模板、文档与合成样本数据：
CC-BY-4.0（`LICENSE-DATA`）。标准/控制项只引用编号与原创短释义，不复制标准正文。

## 安全问题报告

报告中不要包含真实证据、prompt、工具结果、凭证或密钥。请通过交付本预览的私密渠道，
或在有仓库后使用其私密漏洞报告入口。见 [SECURITY.md](SECURITY.md)。
