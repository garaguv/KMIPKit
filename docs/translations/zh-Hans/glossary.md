# 简体中文术语表

本表规定中文文档里每个术语的译法，让同一个英文词在所有页面里都译成同一个
中文词。所有语言共同的规则见 [Translating](../../translating.md)。需要的词
不在表里时，在同一次改动中把它加进来。

## 行文

- 按中国大陆开发者写技术文档的习惯来写：句子短，先说结论。英文一句太长，
  就拆成两句；英文的语序不必保留。
- 能省略主语就省略。必须称呼读者时用“你”，不用“您”。
- 步骤用动词开头：“运行”“打开”，不写“请运行”。
- 标题不加句号。表格里的短语照英文：英文有句点就用“。”，没有就不加。
- 少用“被”和“的”。*it is refused* 是“会遭到拒绝”或“服务器会拒绝”，
  不是“它被拒绝了”。
- *may*、*must*、*should*、*can* 各有各的译法，不能互换，警告里尤其如此：

  | 英文 | 中文 |
  |---|---|
  | must, has to | 必须 |
  | should | 应该 |
  | may（许可）, can | 可以、能 |
  | may（可能性） | 可能 |
  | never | 绝不、从不 |
  | only | 只、仅 |

### 标点与空格

- 中文句子用全角标点：，。：；？！（）“”。代码、命令、版本号里的标点不动。
- 并列的词用顿号：TTLV、JSON 或 XML。
- 中文与西文单词、数字、`代码`、*斜体名称*之间留一个空格：“用 AES 密钥加密”
  “30 秒”。全角标点旁边不留空格。
- 数字、版本、端口、大小照抄。英文用单词写的数，中文用汉字：*eight languages*
  是“八种语言”，*two forms* 是“两种形式”。
- 粗体以标点结尾时，后面要留一个空格：`**重试。** 连接断开后……`。没有这个
  空格，Markdown 不会把它显示成粗体。粗体以标点或 `代码` 开头时，前面同样要留。
- 只有英文版的页面，在侧边栏的名称后面加“（英文）”。决策记录的标题不翻译，
  因为它们是英文文档的名称。

## 保留英文的内容

| 内容 | 原因 |
|---|---|
| 斜体且首字母大写的名称：*Create*、*Unique Identifier*、*Active* | 是 KMIP 标准里的名称，规范、跟踪和错误消息里都这样写。 |
| KMIP 的类型名：Text String、Byte String、Integer、Date Time…… | 同上。泛指时才写“字符串”“整数”。 |
| 所有 `代码`、命令、设置名、错误消息的原文 | 读者要照着输入或搜索。 |
| KMS、HSM、TTLV、TLS、PKCS#11、JWT、JWK Set、KEM、MAC、IV、nonce、span | 中文开发者直接这样说。 |
| profile（服务器 profile、KMIP 的 *Profiles*） | 译成“配置文件”会与真正的配置文件混淆：profile 是某个产品所需设置的集合，也可以保存成一个文件。 |
| provider、starter、operator、crate、wheel、feature（Cargo 的）、future、README | 是各个生态系统自己的叫法。 |
| Rust、Java、Spring Boot、Terraform 以及各产品名 | 专有名词。 |

## 术语

| 英文 | 中文 |
|---|---|
| activate, deactivate | 激活、停用 |
| additional authenticated data | 附加认证数据 |
| agree on (a version, a group) | 协商、商定 |
| answer, response | 响应 |
| approved (cryptography, FIPS) | 获批准的 |
| argument | 参数 |
| asynchronous | 异步 |
| attestation | 证明（attestation） |
| attacker | 攻击者 |
| attribute | 属性 |
| audit | 审计 |
| authentication tag | 认证标签 |
| authority (of certificates) | 证书颁发机构（CA）；后文可只写 CA |
| backport | 向后移植 |
| backup | 备份 |
| balancer | 负载均衡器 |
| barcode (of a tape) | 条形码 |
| batch, batch item | 批处理、批处理项 |
| battery (of the verification) | 验证用例集 |
| binding | 绑定 |
| blind index | 盲索引 |
| blocking | 阻塞 |
| breaking change | 不兼容的变更 |
| bring your own key | 自带密钥（BYOK） |
| build | 构建；只指编译器时是“编译” |
| byte string（泛指） | 字节串 |
| call | 调用 |
| callback | 回调 |
| case player (OASIS) | OASIS 用例回放器 |
| central server (of policies) | （策略的）中央服务器 |
| certificate, client certificate | 证书、客户端证书 |
| changelog | 变更日志 |
| cipher suite | 密码套件 |
| ciphertext, plaintext | 密文、明文 |
| claim (of a server) | 声明 |
| clean up | 清理 |
| client, server | 客户端、服务器 |
| column (a key of one column, of any column) | 列（属于一个列、属于任何列） |
| column, row, query (of a database) | 列、行、查询 |
| command, command line | 命令、命令行 |
| compromise (the reason of a *Revoke*) | 泄露 |
| connection | 连接 |
| constraints, defaults (of the server) | 约束、默认值 |
| context (of the envelope) | 上下文 |
| correlation value | 关联值 |
| credential | 凭据 |
| critical (a *Message Extension*) | 关键 |
| crypto-agility | 密码敏捷性 |
| cryptography, cryptographic | 密码学；固定搭配里是“密码”：密码模块、密码运算 |
| data key | 数据密钥 |
| decision record | 决策记录 |
| default, by default | 默认值、默认 |
| defect, finding (of a threat model) | 缺陷、结论 |
| dependency | 依赖 |
| deprecated | 已弃用 |
| destroy | 销毁 |
| diagnostics | 诊断 |
| directory, folder | 目录、文件夹 |
| encoding | 编码 |
| encrypt, decrypt, re-encrypt | 加密、解密、重新加密 |
| encrypted column | 加密列 |
| enumeration, structure | 枚举、结构 |
| envelope, envelope encryption | 信封、信封加密 |
| environment variable | 环境变量 |
| erase (a secret in memory) | 擦除 |
| error kind | 错误类别 |
| event | 事件 |
| evidence | 依据 |
| exchange (a request and its response) | 交互 |
| exit code | 退出码 |
| exit status (of the command line) | 退出状态 |
| expire; end (a certificate) | 过期；到期 |
| exporter | 导出器 |
| external key store (AWS) | 外部密钥存储 |
| failure | 失败；故障 |
| fake server | 模拟服务器 |
| feature (of the library) | 功能 |
| field | 字段 |
| file | 文件 |
| fill (a field) | 填写 |
| finding, observation (of the probe) | 结论、观察结果 |
| fingerprint (of a value) | 指纹 |
| from 1.5.0 on | 自 1.5.0 起 |
| flag | 标志 |
| formerly (the old name of a product) | 原名，写在括号里：Eviden KMS（原名 Cosmian KMS）5.30.0。一页中第一次出现时照英文写，之后只写 Eviden KMS |
| free (memory) | 释放 |
| guard (of crypto-agility) | 守卫 |
| guide | 指南 |
| handler | 处理程序 |
| handshake (whole, shorter) | 完整的握手、较短的握手 |
| handshake | 握手 |
| hash | 哈希 |
| header (of a message; of the PROXY protocol) | 消息头、请求头；头部 |
| hint | 提示 |
| hook, request hook | 钩子、请求钩子 |
| identifier | 标识符 |
| idle (a connection) | 空闲 |
| in flight | 进行中 |
| in place (rewrap) | 就地 |
| in the clear | 明文形式、以明文 |
| instant server (of the measurements) | 即时应答服务器 |
| inventory | 清单 |
| issue (a certificate) | 签发 |
| item (counted by a limit) | 条目 |
| item (of a message; of a list) | 条目；项 |
| journal (of a transfer) | 转移记录 |
| journal (of the central server of policies) | 发布记录 |
| key, key pair | 密钥、密钥对 |
| key block, key material | 密钥块、密钥材料 |
| key exchange group | 密钥交换组 |
| key manager | 密钥管理系统 |
| known gap | 已知不足 |
| lease | 租约 |
| ledger (of the probe) | 台账 |
| lenient, strict | 宽松、严格 |
| library, shared library | 库、共享库 |
| life of a key | 密钥的生命周期 |
| link (symbolic) | 链接、符号链接 |
| listener | 监听器 |
| log | 日志 |
| look (at a KMS, of the operator) | 查看 |
| managed object | 托管对象 |
| mask, usage mask | 掩码、用途掩码 |
| message | 消息 |
| metrics | 指标 |
| migration (of algorithms) | 迁移 |
| mutual TLS | 双向 TLS |
| nesting | 嵌套 |
| object | 对象 |
| on, off | 开启、关闭 |
| opaque object（泛指） | 不透明对象 |
| open (an envelope, sealed data) | 解封；打开的是文件和连接 |
| opened data key (by the KMS) | 已解开的数据密钥 |
| operation | 操作 |
| option, setting | 选项、设置 |
| outcome, result | 结果 |
| package | 包 |
| padding | 填充 |
| passphrase (of a private key) | 口令 |
| password | 密码 |
| payload | 载荷 |
| peer, the other end | 对端 |
| policy | 策略 |
| pool, asynchronous pool | 连接池、异步连接池 |
| post-quantum | 后量子 |
| preview | 预览 |
| principal (of the threat model) | 参与方 |
| private key, public key, symmetric key | 私钥、公钥、对称密钥 |
| probe (`kmipkit-probe`) | 探测工具；动词是“探测” |
| program with more rights than who started it | 权限高于启动它的用户的程序 |
| program's settings (its configuration) | 程序的配置 |
| random | 随机 |
| receipt | 回执 |
| refinement (of a shortcut) | 附加设置 |
| refuse | 拒绝 |
| rehearsal, dry run | 演练 |
| release | 发布版本；动词是“发布” |
| release candidate | 候选版本 |
| release page (of GitHub) | （GitHub 的）发布页 |
| renew, renewal (of a certificate) | 续期 |
| report | 报告 |
| repository, clone | 仓库、克隆 |
| request | 请求 |
| request form (as opposed to a shortcut) | 请求形式 |
| retire (an object) | 退役 |
| retry | 重试 |
| reuse (a TLS session) | 重用 |
| revocation list | 吊销列表 |
| revoke | 吊销 |
| rewrap | 重新包装 |
| rotate, rotation | 轮换 |
| round trip | 往返 |
| run (of the probe) | 运行，“一次运行” |
| run time (at) | 运行时 |
| seal, sealed data | 密封、密封数据 |
| secret (any sensitive value; a password kept in the KMS) | 机密信息；机密 |
| segment (of sealed data) | 分段 |
| serial (of a policy) | 序号 |
| server for tests | 用于测试的服务器 |
| server profile | 服务器 profile |
| session (of TLS) | 会话 |
| shared secret (of a KEM) | 共享秘密 |
| shortcut (of the client) | 快捷方法 |
| sign, signature, verify | 签名、签名、验证；“验签”只用在很短的标签里 |
| signature algorithm | 签名算法 |
| sink (of the threat model) | 敏感操作 |
| source, target (of a transfer) | 源、目标 |
| specification, standard | 规范、标准 |
| split key, share | 拆分密钥、份额 |
| stack, heap | 栈、堆 |
| state | 状态 |
| store (of policies) | 存储 |
| stream | 流 |
| suite (of the envelope; of tests) | 套件；测试套件 |
| supply chain | 供应链 |
| tag (of KMIP; of Git) | 标签；Git 标签 |
| tenant | 租户 |
| test, test vector | 测试、测试向量 |
| thread, thread-safe | 线程、线程安全 |
| threat model | 威胁模型 |
| threshold (of a split key) | 阈值 |
| throwaway certificates | 一次性证书 |
| ticket (of a session) | 票据 |
| timeout | 超时；指时长时是“超时时间” |
| token | 令牌 |
| trace (of the library; of OpenTelemetry) | 跟踪；链路追踪 |
| transcript (of the probe) | 会话记录 |
| transfer (of keys between servers) | 转移 |
| transport | 传输方式；程序自己实现的是“自定义传输” |
| troubleshooting | 故障排查 |
| upgrade | 升级 |
| usage limits | 用量限制 |
| user name | 用户名 |
| vendor, vendor extension | 厂商、厂商扩展 |
| verification (of a server) | （对服务器的）验证 |
| warning (the block) | 警告 |
| workflow | 工作流 |
| wrap, unwrap, wrapped key | 包装、解包、已包装的密钥 |
| wrapping key | 包装密钥；与动词易混时写“用于包装的密钥” |
| wrong usage | 用法错误 |
| zeroize | 清零 |

### 已经确定的译法及理由

以下译法已经确定，不要改动。

- **profile** 不翻译：“配置文件”会与真正的配置文件混淆，而 profile 本身也可以保存成文件。
- **密码**单独出现时是 *password*，因为开发者都这样说；表示 *cryptography* 时只用在固定搭配里（密码学、密码敏捷性、密码套件、密码模块、密码运算），这些是通行的术语。
- **口令**是私钥的 *passphrase*：与 *password* 分开，读者才知道要提供的是哪一个。
- **密封 / 解封**（*seal*、*open*）只用于信封：“打开”已用于文件和连接。
- **包装 / 解包**（*wrap*、*unwrap*）是用一个密钥加密另一个密钥，不译成“封装”：**封装 / 解封装**留给 KEM 的 *Encapsulate* 和 *Decapsulate*，两种操作会出现在同一页里。
- **快捷方法**（*shortcut*）：它们是客户端的方法，而“快捷方式”是桌面图标，“快捷键”是键盘按键。
- **附加设置**（*refinement*）：它们是在快捷方法之后追加、用来补充请求的调用，直译成“细化”看不出这一点。
- **探测工具**（*probe*）：它是运行一次就结束的命令；“探针”会让人想到常驻的监控程序或 Kubernetes 的健康检查。
- **转移**（*transfer*）是把密钥搬到另一台服务器，**迁移**（*migration*）是换成另一种算法：两者是不同的功能，用同一个词会让人看错页面。

### 容易混淆的几组词

- **跟踪**是本库的 trace，即一次请求的事件；**链路追踪**是 OpenTelemetry 的 trace。
- **类型**是 *type*；**类别**是错误的 *kind*。
- **吊销**既用于证书，也用于密钥（*Revoke*）；不写“撤销”，“撤销”留给 *undo*。
