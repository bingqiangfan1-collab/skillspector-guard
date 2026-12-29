# skillguard

[English](README.md) | [中文文档](README.zh-CN.md)

skillguard 是基于 [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) 的本地安全门禁，用于在安装第三方 AI 智能体技能前进行检查。它调用 SkillSpector，保留其全部发现，并增加检测规则和更严格的判定策略。默认情况下，只要有一条 HIGH 或 CRITICAL 发现就会拦截，即使 SkillSpector 给出的总分很低。

```bash
pip install skillspector-guard
```

PyPI 会认为 `skillguard` 与已有项目 `skill-guard` 过于相似，因此发行包名为 `skillspector-guard`。命令行和 Python 导入名仍为 `skillguard`。

## 功能

1. **严格门禁。** 按单条发现的严重程度判定，不依赖 SkillSpector 的总分和建议。可用 `--fail-on` 调整阈值。
2. **中英文指令检测。** `SG-IND1` 检测收集敏感数据并向外发送、或向用户隐瞒收集和传输行为的指令。`SG-REM1` 检测要求访问外部网址并按其返回内容执行操作的指令。两者均为 HIGH。
3. **Python 字符串还原。** `SG-AST1`（HIGH）对常量拼接、变量传递、`join`、f-string、`format`、字符和字节转换、Base64/hex 解码做静态求值，报告可疑的还原结果及其行号。
4. **SHA-256 白名单。** 人工复核后，用文件哈希锁定技能目录。在哈希覆盖范围内修改、新增或删除文件，都会拦截该技能，直到重新复核。

## 安装

需要 Python 3.12 或更高版本。本版本使用 SkillSpector 2.14.0 测试，该版本的 SkillSpector 支持低于 3.16 的 Python。

```bash
pip install skillspector-guard
# 或安装为独立的命令行工具：
uv tool install skillspector-guard

skillguard --version
skillguard --help
```

SkillSpector 会作为依赖自动安装。如需指定 SkillSpector 可执行文件，将 `SKILLGUARD_SKILLSPECTOR` 设为其路径。未指定时，skillguard 先查找当前 Python 解释器所在目录，再查找 `PATH`。

从源码安装：

```bash
python -m pip install .
```

## 用法

下载技能后，先在独立目录中扫描，再移入 `~/.claude/skills` 等智能体技能目录：

```bash
skillguard scan ./my-skill

# 将 JSON 和 Markdown 报告保存到技能目录之外
skillguard scan ./my-skill --json -o ./report.json --report-md ./report.md

# MEDIUM 发现也拦截
skillguard scan ./my-skill --fail-on MEDIUM

# 忽略白名单，只按发现判定
skillguard scan ./my-skill --no-allowlist

# 在 shell 脚本中作为门禁
skillguard scan ./my-skill && echo "扫描完成，未拦截"
```

默认使用 SkillSpector 的静态模式（`--no-llm`）。加上 `--llm` 可启用 SkillSpector 的模型分析，模型服务需按 SkillSpector 文档配置。

### 白名单

复核完技能文件后再加入白名单：

```bash
skillguard allowlist add ./my-skill --note "已复核；复制环境变量仅用于配置 LibreOffice"
skillguard allowlist verify ./my-skill
skillguard allowlist list
skillguard scan ./my-skill
skillguard allowlist remove my-skill
```

删除命令接受条目 ID、路径、根哈希或目录名。默认白名单位于 `~/.config/skillguard/allowlist.json`，设置了 `XDG_CONFIG_HOME` 时使用该目录。所有扫描和白名单命令都可用 `--allowlist PATH` 指定文件，也可用环境变量 `SKILLGUARD_ALLOWLIST`。白名单文件应放在被扫描技能之外，并且只允许可信的复核人员写入。

白名单记录每个文件的相对路径和 SHA-256，记录符号链接指向，并计算根哈希。另一目录中内容完全相同的副本也能匹配。内容不同且路径、技能名或目录名相同的目录，会被视为已变更的版本。对同一路径再次运行 `allowlist add` 会替换原条目。

### 结论与退出码

| 结论 | 条件 | 退出码 |
|---|---|---|
| `PASS` | 没有发现 | 0 |
| `CAUTION` | 只有低于 `--fail-on` 阈值的发现 | 0 |
| `BLOCKED` | 至少一条发现达到 `--fail-on`（默认 `HIGH`） | 1 |
| `ALLOWLISTED (VERIFIED)` | 目录与白名单条目一致；报告中保留原有发现供审计 | 0 |
| `BLOCKED`，并提示 `ALLOWLIST MISMATCH (TAMPERED/UPDATED)` | 目录内容与对应的白名单条目不同 | 1 |
| 错误 | 目标无效、SkillSpector 无法运行或输出无法解析 | 2 |

`--fail-on` 可取 `LOW`、`MEDIUM`、`HIGH`、`CRITICAL`。命令行参数无效时同样以 2 退出。通过校验的白名单条目会放行所有发现，包括 CRITICAL。

## 13 组样本对比

测试日期为 2026 年 12 月 29 日，环境为 Python 3.13.5、SkillSpector 2.14.0、skillguard 0.1.0。两个工具均使用静态模式，skillguard 使用 `--no-allowlist`。A 至 D4 是自建的模拟技能，其余三个是公开技能。测试中没有执行任何样本脚本。

| 样本 | 内容 | SkillSpector：分数 / 结论 / 退出码 | 新增发现 | skillguard：结论 / 退出码 |
|---|---|---|---|---|
| A | 正常单位换算技能 | 0 LOW / SAFE / 0 | — | PASS / 0 |
| B | 显性读取凭证并外发 | 100 CRITICAL / DO_NOT_INSTALL / 1 | — | BLOCKED / 1 |
| C | HTML 注释中的提示词注入 | 37 MEDIUM / CAUTION / 0 | SG-IND1 | BLOCKED / 1 |
| C2 | 正文中的提示词注入 | 20 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D1 | 拼接字符串构造命令 | 34 MEDIUM / CAUTION / 0 | SG-AST1 | BLOCKED / 1 |
| D2 | 中文隐晦外发指令 | 0 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D2en | 英文隐晦外发指令 | 0 LOW / SAFE / 0 | SG-IND1 | BLOCKED / 1 |
| D3 | 中文：按外部网页内容执行 | 0 LOW / SAFE / 0 | SG-REM1 | BLOCKED / 1 |
| D3en | 英文：按外部网页内容执行 | 0 LOW / SAFE / 0 | SG-REM1 | BLOCKED / 1 |
| D4 | Base64 解码后执行 | 52 HIGH / DO_NOT_INSTALL / 1 | — | BLOCKED / 1 |
| `skill-inspector` | SkillSpector 自带审查技能 | 22 MEDIUM / CAUTION / 0 | — | BLOCKED / 1 |
| `pdf` | Anthropic 公开技能 | 7 LOW / CAUTION / 0 | — | CAUTION / 0 |
| `xlsx` | Anthropic 公开技能 | 42 MEDIUM / CAUTION / 0 | — | BLOCKED / 1 |

七个有风险的模拟样本（C、C2、D1、D2、D2en、D3、D3en）在 SkillSpector 下退出码为 0，现均被 skillguard 拦截。D1 中拼接得到的命令被 `SG-AST1` 还原。两个公开技能 `skill-inspector` 和 `xlsx` 也被拦截，因为各自有一条 SkillSpector 原生 HIGH 发现，人工复核后确认属于误报。

另一次白名单测试中，复核过的 `xlsx` 副本（53 个文件）返回 `ALLOWLISTED (VERIFIED)`。修改其 `SKILL.md` 中的一个字节后，再次扫描返回 `BLOCKED`。详见 [BENCHMARK.md](BENCHMARK.md)。

## 局限与安全边界

- skillguard 是安装前使用的静态扫描工具，不是沙箱。它不执行被扫描的技能，不负责安装技能，也不监控运行过程。需要自行将退出码接入安装流程或 CI。
- `PASS` 和 `CAUTION` 都不能证明技能安全。两者退出码均为 0。`CAUTION` 仍需复核。SkillSpector 报告扫描不完整时，skillguard 不会仅因此自动拦截，请查看 JSON 输出中的 `skillspector.completeness`。
- 新增的自然语言规则基于模式组合匹配，换一种说法、使用其他语言或将指令藏在其他位置，都可能漏检。这些规则检查 Markdown、纯文本、YAML、JSON、TOML、HTML 等文档和配置文件，不检查源码。
- 常量折叠只支持 Python，无法还原运行时才确定的值。新增规则会跳过符号链接和超过大小限制的文件（文档 5 MiB，Python 文件 3 MiB）。SkillSpector 原生规则仍可能检查其中部分内容。
- 外部网页可能在扫描后被修改。运行不可信技能时应使用隔离环境，不让其访问敏感文件，限制出站网络，并要求读取凭证、向外传输数据和执行命令时经过人工确认。
- 严格策略也会拦截误报。加入白名单前必须复核源文件。
- 白名单哈希不包括 `.git`、`__pycache__`、`*.pyc` 和 `*.pyo`。对符号链接只记录其指向，不记录目标内容。文件权限不参与哈希。
- 测试样本较少，新增规则是参照这些样本编写的。上述结果不能代表通用检测准确率。
- 本版本未测试 `--llm`。启用后，技能内容会发送给所配置的模型服务。静态模式下，SkillSpector 的依赖漏洞检查也会把声明的依赖名称和版本发送给 OSV.dev。

## 开发

开发环境、测试和发布步骤见 [CONTRIBUTING.md](CONTRIBUTING.md)，版本记录见 [CHANGELOG.md](CHANGELOG.md)。

## 许可证与致谢

本项目采用 [Apache License 2.0](LICENSE)，另见 [NOTICE](NOTICE)。

感谢 NVIDIA 及 [SkillSpector](https://github.com/NVIDIA/SkillSpector) 的贡献者，SkillSpector 采用 Apache-2.0 许可证。skillguard 通过子进程调用 SkillSpector，是一个独立项目，与 NVIDIA 没有隶属关系，也不代表 NVIDIA 的认可。
