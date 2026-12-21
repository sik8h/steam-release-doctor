# steam-release-doctor

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

一款在 Steam 发布前检查构建文件夹的 CLI。指定要上传的文件夹，它会静态
检查常混入 depot 的机械性错误：残留的 `steam_appid.txt`、缺失的 DLL、
调试符号、秘密文件、错误的胶囊图尺寸，以及尚未准备的 AI 披露草稿。

本工具为非官方工具，与 Valve 无关，也未获得 Valve 的背书。

## 运行要求

- Python 3.9 或更高版本
- 无第三方依赖（仅使用 Python 标准库）

## 安装与运行

克隆仓库后可直接运行：

```bash
python3 steam_release_doctor.py check <build_dir>
```

也可以安装后使用控制台命令：

```bash
pip install .
steam-release-doctor check <build_dir>
```

## 用法

```text
steam-release-doctor check <build_dir> [options]
steam-release-doctor check-scripts <path> [options]
steam-release-doctor init-config [path]
steam-release-doctor completion bash|zsh|fish
steam-release-doctor --version
```

`check` 选项：

| 选项 | 含义 |
| --- | --- |
| `--assets DIR` | 同时检查 `DIR` 中的商店/库图片（尺寸见下） |
| `--assets-profile default\|release` | 美术资源完整性配置（默认 `default`）；`release` 还会将缺失的 Shortcut Icon、App Icon 或 Event Cover 报告为错误（需要 `--assets`） |
| `--ai-disclosure FILE` | 检查 AI 披露草稿文件是否已准备 |
| `--require-ai-disclosure` | 缺少 AI 披露草稿时视为错误 |
| `--store-copy FILE` | 检查商店文案草稿文件（见下） |
| `--cloud-config FILE` | 检查 Steam Cloud 配置草稿文件（见下） |
| `--config FILE` | 从配置文件读取设置（见 `init-config`） |
| `--format text\|json\|github\|sarif\|html` | 输出格式（默认 `text`） |
| `--fail-on error\|warning\|never` | 使退出码为 1 的最低严重程度 |
| `--max-file-mb N` | 对大于 `N` MB 的单个文件发出警告 |
| `--max-total-mb N` | 整个构建大于 `N` MB 时发出警告 |
| `--expect-exe NAME` | 必须存在此名称的可执行文件 |
| `--require-steam-api` | 必须存在 Steam API 库 |
| `--ignore GLOB` | 忽略与此 glob 模式匹配的路径 |
| `--duplicates` | 同时报告浪费 depot 空间的重复文件 |
| `--scripts PATH` | 同时检查 `PATH` 处的 SteamPipe VDF 脚本（见下） |
| `--scan-content` | 与 `--scripts`（或 `check-scripts`）一起使用：扫描映射文件内容中的秘密模式（可选功能，见下） |
| `--baseline FILE` | 抑制基线 `FILE` 中记录的已知发现（见下） |
| `--write-baseline FILE` | 将当前发现作为基线 JSON 记录到 `FILE` |
| `--output FILE` | 将报告写入 `FILE` 而不是标准输出（见下） |

`init-config [path]` 会写出一个配置模板，可编辑后通过 `--config` 传回。
配置键包括 `ignore`、`expect_exe`、`max_file_mb`、`max_total_mb`、
`require_steam_api`、`fail_on`、`assets`、`assets_profile`、`ai_disclosure`、
`require_ai_disclosure`、`store_copy`, `cloud_config`、`scripts`、`scan_content` 和
`duplicates`。
配置文件中的相对路径以配置文件所在文件夹为基准解析，命令行选项优先于
配置值。`check-scripts` 也接受 `--config`（应用 `scan_content` 和
`fail_on` 键）。配置文件中启用的布尔键也可以通过
`--no-duplicates`、`--no-scan-content`、`--no-require-steam-api` 和
`--no-require-ai-disclosure` 在命令行中关闭。

`completion bash|zsh|fish` 会将 shell 补全脚本输出到标准输出，例如
`source <(steam-release-doctor completion bash)`。补全内容包括命令、
选项（包括 `-h`）、`--format` 与 `--fail-on` 的值，以及文件路径。

### 退出码

| 代码 | 含义 |
| --- | --- |
| 0 | 没有达到 `--fail-on` 严重程度的发现 |
| 1 | 存在达到 `--fail-on` 严重程度的发现 |
| 2 | 用法或 I/O 错误（例如构建文件夹不存在） |

## 检查项目

### 构建文件夹

- 构建中残留的 `steam_appid.txt`（错误）。Valve 文档要求不要随构建发布
  这个开发用文件，因为它会覆盖 Steam 提供的 App ID。
- 找不到可执行文件，或缺少 `--expect-exe` 指定的可执行文件。空的 `.app`
  包不算可执行文件，其中必须在 `Contents/MacOS` 下有可执行文件。
- Steam API 库缺失（使用 `--require-steam-api` 时），或其架构与可执行
  文件不一致。
- Windows 可执行文件导入的（PE 导入表）非系统 DLL：如果构建中完全没有，
  为错误；如果只存在于与可执行文件不同的文件夹中，为警告（加载器搜索
  路径问题）。
- 由导入 DLL 推断的再分发包（SRD086，信息，每个包和架构一条）：
  VC++ 2005-2022、DirectX June 2010、.NET Framework 和现代 .NET。
  未随包提供的再分发 DLL 在此报告，而不是作为缺失 DLL 错误，因为在
  Steamworks 的 Redistributables 选项卡中声明该包也能解决。随包副本和
  随包安装程序会一并注明。
- 约 2GB 或更大的单个巨大可执行文件（SRD087，警告），以及 setup、
  installer、downloader、bootstrap、patcher、updater 程序和 `.msi`、
  `.pkg`、`.dmg` 等安装包之类的外部安装程序/下载器痕迹（SRD088，
  警告）。已知的通用再分发安装程序和由 InstallScript 运行的安装程序
  会被排除。
- 调试符号，以及 Unity 的 `*_DoNotShip` /
  `*_BackUpThisFolder_ButDontShipItWithYourGame` 文件夹。
- 随包提供或被导入的调试 CRT DLL，例如 `MSVCP*D.dll`、
  `VCRUNTIME*D.dll`、`ucrtbased.dll`（SRD061，警告）；不匹配的 Unity
  `<name>.exe` / `<name>_Data` 配对（SRD062，警告）；以及 macOS 已无法
  运行的纯 32 位 Mach-O 二进制文件（SRD063，错误）。
- `.log`、`.dmp`、`.DS_Store` 等开发残留文件。
- FIFO、设备文件等特殊文件不会被打开，而是以警告形式报告并跳过。
- 秘密文件（`.env`、私钥文件）和文件内容中的秘密模式。4 MiB 及以下的文件
  不论扩展名都会检查，但包含 NUL 字节的二进制文件会跳过。超过 4 MiB 的
  文件只检查开头和结尾各 512 KiB，并以信息形式报告这是部分检查。匹配到的
  秘密值绝不会被打印。
- 过大的单个文件、构建总大小，以及（使用 `--duplicates` 时）重复文件。
- 空文件和空文件夹。
- 仅大小写不同的文件名冲突，以及 Windows 保留名称
  （`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`）。
- Linux/macOS 二进制文件缺少执行权限位。
- 看起来像开发构建或调试构建的文件名。

### 商店/库图片（`--assets`）

图片文件通过文件名关键词识别：`header`、`small`、`main`、`vertical`、
`library_capsule`、`library_header`、`hero`、`logo`、`screenshot`。
预期尺寸遵循 Valve 的 Steamworks 文档（自 2024 年 8 月起为现行尺寸，
旧尺寸不再被接受）。

| 资产 | 尺寸 |
| --- | --- |
| 头部胶囊图 | 920×430 |
| 小胶囊图 | 462×174 |
| 主胶囊图 | 1232×706 |
| 垂直胶囊图 | 748×896 |
| 库胶囊图 | 600×900 |
| 库头部图 | 920×430 |
| 库英雄图 | 3840×1240 |
| 库徽标 | PNG，宽 1280px 或高 720px，带透明度 |
| 截图 | 至少 5 张，每张至少 1920×1080，16:9 |

同一文件夹中的预告片（文件名包含 `trailer`，或 `.mp4`/`.mov`/`.wmv`
文件）也会被检查（SRD044-SRD053）。预告片规则大多是 Valve 的推荐
事项，因此为警告级别：容器不是 `.mp4`/`.mov`/`.wmv`、元数据无法解析、
分辨率超过 1920×1080、宽高比不是 16:9 或 4:3、帧率不在 30/60fps
系列内、平均比特率低于 5,000 Kbps、视频/音频编解码器不是 H.264/AAC、
音频采样率不是 44/44.1/48 kHz。完全没有预告片时报告为信息，截图
重复报告为警告。WMV/ASF 文件也会检查其内部规格（分辨率、宽高比、
帧率、比特率、编解码器和音频采样率）。

同一文件夹中的商店描述栏资产（文件名包含 `description`，或
`description/` 子文件夹中的文件）也会被检查（SRD054-SRD060），全部为
警告级别：不支持的格式（支持 PNG、JPG、GIF、WEBP、MP4、WEBM）、图片
宽度低于推荐的 1170 px 或超过 4096 px、单张图片达到 5 MB 或更大、
动画超过 12 秒、截图与描述栏 GIF 合计达到 15 MB 或更大，以及无法解析
的文件。如果没有描述栏资产，则跳过这些检查。

同一文件夹中的可选资产仅在存在时检查，因此缺失不会报错：
Page Background 1438×810、Bundle Header 707×232、App Icon 184×184 JPG、
Event Cover 800×450、Event Header 1920×622。存在但尺寸不正确为错误
（SRD026）；非 JPG 的 App Icon 为警告（SRD032）。

使用 `--assets-profile release`（配置键 `assets_profile`）时，Valve
图形资产概览中标为 Required 的 Shortcut Icon（256×256 或 512×512
ICO/PNG）、App Icon 和 Event Cover 也必须存在：缺失即为错误
（SRD025），此外始终必需的胶囊图、库图片和至少 5 张截图不变。
默认配置保持上述仅在存在时检查的行为，Page Background、Bundle
Header、Event Header 和 Mac 图标在两种配置中均为可选。损坏或格式
错误的 Shortcut Icon 不算存在。没有
`--assets` 时使用 `release` 是用法错误。

同一文件夹中的成就图标也仅在存在时检查（`achievements/` 子文件夹，或以
`_ACHIEVED` / `_UNACHIEVED` 结尾的文件名）；没有图标时不报告任何内容。
配对不一致为 SRD072，数量为 SRD073（摘要信息，超过 100 个为警告，
超过 5,000 个为错误），字节完全相同的图标复用为 SRD074，格式、
非正方形或小于 64px 为 SRD075 警告（尺寸建议为信息）；损坏的图标
复用 SRD032。

### AI 披露（`--ai-disclosure`）

Steam 的内容调查（Content Survey）会询问游戏中是否包含 Pre-Generated
AI 内容（开发期间用 AI 工具制作并随游戏发布的内容）或 Live-Generated
AI 内容（游戏运行时由 AI 生成的内容）。本工具只检查你是否准备了说明
这些内容的披露草稿文件，不会替你提交调查。

### 商店文案（`--store-copy`）

`--store-copy FILE` 检查商店文案草稿（SRD064-SRD071）。请使用带标签的
章节（`Name`、`Short description`、`About`、`Tags`、`Support`）；
也支持韩语标签和 Markdown 标题，无标签正文视为 `About`。文件缺失、
无法读取或为空是错误（SRD064），其余为警告：TODO/TBD 占位符
（SRD065）、价格或折扣表达（SRD066）、日期或发布表达（SRD067）、
描述中的链接或联系方式以及没有联系方式的支持章节（SRD068）、标签
缺失、过少、过多或重复（SRD069）、短描述缺失或过长、标记或缺少
`About`（SRD070）、缺少游戏名称或没有英文文案（SRD071）。这些是
启发式检查，游戏内价格或剧情日期可能误报；确认无误后可用基线抑制。

披露章节（`EULA`、`Third-party account`、`DRM`、`Anti-cheat`、
`Legal lines`；也支持韩语标签）也会检查（SRD082-SRD085）：未决定的
披露（全部缺失为信息，部分缺失为警告）、只有链接或过短或在法律行中
提及的 EULA、没有提供者名称的第三方账号、没有服务名称的 DRM 或
反作弊。如果构建中含有反作弊/DRM 文件或 `EULA*.txt`，而草稿却写
`none`，该矛盾会发出警告。

平台、架构和语言声明（`Platforms`、`Languages` 和
`System requirements` 章节；也支持韩语标签）会与构建中的可执行文件
交叉核对（SRD089-SRD091）：声明的平台没有匹配的可执行文件是警告
（未声明平台的可执行文件为信息），没有可执行文件满足 64 位、Apple
Silicon、Intel Mac 或 ARM64 声称是警告，未知、重复或缺少英文的语言
名称是警告，而没有文件名证据的声明语言为信息。

### Steam Cloud (`--cloud-config`)

`--cloud-config FILE` 检查 JSON 格式的 Steam Cloud 配置草稿
（SRD076-SRD081；配置键 `cloud_config`）。包括文件缺失、无法读取或
格式错误（SRD076）、字节配额和最大文件数（SRD077）、根路径和子目录
（SRD078）、文件模式（SRD079）、OS 限制和根覆盖（SRD080），以及预期
存档文件（SRD081）。它不会读取 Steamworks 设置，也不会同步任何文件。

### SteamPipe 构建脚本（`check-scripts`、`--scripts`）

`check-scripts <path>` 会在运行 SteamCMD 之前静态检查 SteamPipe VDF 构建
脚本。`<path>` 可以是单个脚本文件，也可以是包含 `app_build*.vdf` 脚本的
文件夹。`check --scripts <path>` 会把同样的脚本检查与构建文件夹检查一起
运行。输出格式（`--format`）、`--fail-on` 和退出码约定与 `check` 相同。

- VDF 语法错误和重复键（例如重复的 `FileMapping` 或 `FileExclusion`）
  会被保留并检查，不会被悄悄丢弃。
- 应用脚本与每个 depot 脚本之间的 `AppID`、`Depots`、`DepotID` 一致性。
- `ContentRoot` 必须存在。相对路径以脚本文件夹为基准解析；depot 级别的
  `ContentRoot` 覆盖也以应用脚本文件夹为基准解析。
- `SetLive` 为 `default` 是错误（默认分支不能通过脚本设为上线）。
  `Preview` 和 `Local` 构建会产生警告。
- `FileMapping` 匹配、`Recursive` 和 `FileExclusion` 模式：报告匹配不到
  任何文件的映射，以及 `ContentRoot` 下未被任何 depot 映射的文件。
- 检查每个 depot 的最终文件集合中不应发布的残留文件：`steam_appid.txt`、
  `*.pdb` 调试符号、秘密文件和 Unity `*_DoNotShip` 文件夹。被映射的开发
  残留文件（例如 `.log`、`.DS_Store`）和其他调试符号（`.ilk`、`.dSYM`、
  `.debug`）会产生警告；最终 depot 集合中没有任何可执行文件时也会警告
  （对于仅含内容的 depot，这可能是正常的）。
- 使用 `--scan-content`（可选功能，默认关闭）时，还会扫描最终映射文件的
  内容，查找疑似秘密的模式，规则与构建文件夹扫描相同：匹配到的秘密值
  绝不打印，大文件只扫描一部分，并将此作为信息报告。可用于
  `check-scripts --scan-content` 和 `check --scripts <path> --scan-content`。
- `InstallScript` 文件必须存在、被映射包含，并包含 `Run Process` 节。
  还会报告 `FileProperties` 条目、未知键（疑似拼写错误），以及违反
  `app_build_<AppID>` / `depot_build_<DepotID>` 命名惯例的脚本文件名。

示例脚本位于 `example/steam-scripts/`。其中的 `1234560` 和 `1234561`
是占位符，不是真实的 App 或 Depot ID；请替换为你自己的 ID。

## CI 示例（GitHub Actions）

```yaml
- name: Check Steam build folder
  run: |
    python3 steam_release_doctor.py check build/windows \
      --assets marketing/steam \
      --ai-disclosure docs/ai-disclosure.md \
      --require-ai-disclosure \
      --format github
```

使用 `--format github` 时，发现会以 GitHub Actions 注释形式输出；当发现
达到 `--fail-on` 严重程度时，退出码会使任务失败。

仓库还附带一个复合（composite）GitHub Action，可运行相同的检查：

```yaml
- name: Check Steam build folder
  uses: sik8h/steam-release-doctor@main
  with:
    build-dir: build/windows
    assets: marketing/steam
    ai-disclosure: docs/ai-disclosure.md
    fail-on: error
    extra-args: --require-ai-disclosure
```

Action 输入：

- `build-dir`（必填）：要检查的构建文件夹路径。
- `assets`：Steam 商店/库美术资源文件夹路径（可选）。
- `ai-disclosure`：AI 披露声明文件路径（可选）。
- `fail-on`：使检查失败的严重程度（`error`、`warning` 或 `never`；
  默认 `error`）。
- `extra-args`：追加到检查命令的额外参数，按空白拆分，通配符模式不会
  展开。只传入你自己控制的值；此处不支持包含空格的参数。

## pre-commit

本仓库还提供一个 [pre-commit](https://pre-commit.com/) 钩子，可对构建
文件夹运行 `steam-release-doctor check`。把它添加到
`.pre-commit-config.yaml`：

```yaml
repos:
  - repo: https://github.com/sik8h/steam-release-doctor
    rev: <commit-or-tag> # pin to a revision that contains the hook
    hooks:
      - id: steam-release-doctor
        args: [build/windows]
```

该钩子不接收暂存的文件名（`pass_filenames: false`），且在每次提交时
都会运行（`always_run: true`），因此必须在 `args` 中指定构建文件夹。
也可以在那里添加其他 `check` 选项，例如
`args: [build/windows, --assets, marketing/steam,
--require-ai-disclosure]`。当发现达到 `--fail-on` 严重程度时，钩子会
使提交失败（退出码 1）；参见上文的退出码。

## 基线、SARIF 与 HTML 输出

如果构建中已有暂时无法修复的已知发现，先把它们记录为基线：

```bash
python3 steam_release_doctor.py check build/windows \
  --write-baseline baseline.json
```

然后在 CI 中传入基线，这样只有新问题才会使任务失败：

```bash
python3 steam_release_doctor.py check build/windows \
  --baseline baseline.json --format github
```

- `--baseline FILE` 会抑制检查代码和路径与基线条目一致的发现。
  被抑制的数量始终会显示，不会悄悄抑制任何内容。不再与任何发现
  匹配的基线条目会作为信息报告，以便清理。
- 格式错误的基线文件是错误，以退出码 2 结束。
- `--format sarif` 输出 SARIF 2.1.0，可上传到 GitHub code scanning
  （例如使用 `github/codeql-action/upload-sarif`），发现会出现在
  仓库的 Security 选项卡中。
- `--format html` 输出单个自包含的 HTML 报告，不引用任何外部资源：
  包含摘要和发现表格，被基线抑制的发现会放在折叠部分中。长路径会在
  表格内换行，表格还包含供屏幕阅读器使用的列作用域和表标题。
  与 `--assets` 一起使用时，报告还包含胶囊图预览联系表：每个资产槽位
  一张卡片，嵌入实际图片，并显示文件名、实际尺寸与要求尺寸、格式、
  大小和状态；缺失槽位显示为空占位符。小胶囊图还会以 Steam 自动生成
  的 184×69 和 120×45 尺寸显示，徽标位于透明棋盘格背景上。仅嵌入
  PNG/JPG，单文件上限 5 MiB、总上限 20 MiB（截图最多 10 张），被省略
  的资产会说明原因。报告还会使用每个槽位的代表图片显示七种近似的
  商店／库模拟画面：商店页面顶部、搜索／列表行、主页轮播、促销卡片、
  库网格、最近游玩，以及库详情（Hero 上叠加 Logo，并显示安全区域）。
  这些只是近似效果，可能与 Steam 的实际布局不同。截图缩略图可切换
  主截图（最多 5 张），库详情提供五种徽标位置和安全区域开关；存在
  Page Background 时会将其用作商店页面顶部的背景。报告因此包含原始
  美术资源，分享时请注意。
- `--output FILE` 可将任意输出格式的报告写入 `FILE`。如果无法写入
  文件，工具以退出码 2 结束。

例如，可以将 HTML 报告保存为 CI 工件：

```yaml
- name: Save HTML report
  if: always()
  run: |
    python3 steam_release_doctor.py check build/windows \
      --format html --output steam-report.html
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: steam-release-report
    path: steam-report.html
```

## 稳定性约定（1.x）

1.0.0 声明 1.x 系列的稳定接口：

- 命令名称、选项、退出码（0 通过、1 findings、2 用法/输入输出错误）、
  检查代码（`SRDxxx`）和 JSON 架构键在 1.x 内不会以破坏兼容性的方式
  更改。
- 新的检查和新的选项可以在次版本中添加。
- 如果现有检查的严重程度发生变化，将在 CHANGELOG 中明确说明。
- 检查代码范围：构建文件夹 SRD001-SRD091，SteamPipe 脚本
  SRD100-SRD147（包括基线代码 SRD140），检查代码共 139 种。
  `[$WIN32]` 之类的平台条件无法在本地求值，因此条件项会以
  SRD147 info 报告，不会被当作无条件适用。
- JSON 输出键：顶层为 `tool`、`version`、`build_dir`、`summary`、
  `findings`、`suppressed_findings`；`summary` 包含 `files`、
  `total_bytes`、`errors`、`warnings`、`infos`、`suppressed`；每个
  finding 包含 `code`、`severity`、`path`、`message`、`hint`。
  在 `check-scripts` 中，`build_dir` 的值是脚本文件夹路径。

## 限制

- 仅做静态检查，绝不运行你的游戏。
- DLL 检查读取 PE 导入表，因此看不到运行时动态加载的库。
- 超过 4 MiB 的文件的秘密模式检查只查看开头和结尾各 512 KiB，因此可能
  漏掉藏在大文件中间的秘密。
- 脚本检查仅限本地：depot 是否已在 App Admin 注册、是否包含在包中、
  `SetLive` 分支是否存在，都无法在本地验证。
- 尚未在真实的 Windows 机器上验证。
- Valve 可随时更改图片尺寸和调查措辞。提交前请重新核对官方文档。

## 官方文档

- 图形资产概览：https://partner.steamgames.com/doc/store/assets
- 内容调查（包括 AI 披露）：https://partner.steamgames.com/doc/gettingstarted/contentsurvey
- Steamworks API 概览（包括 `steam_appid.txt`）：https://partner.steamgames.com/doc/sdk/api
- 上传到 Steam（SteamPipe 脚本）：https://partner.steamgames.com/doc/sdk/uploading
- 安装脚本：https://partner.steamgames.com/doc/sdk/installscripts

## 许可证

MIT。见 [LICENSE](LICENSE)。
