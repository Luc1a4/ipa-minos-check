# iPA最低系统检测 / iPA Minimum OS Checker

> 查看 iPA 的声明最低系统版本、二进制编译最低版本及已知强链接依赖，评估目标设备系统兼容性，识别被自签工具改过“最低版本限制”的安装包。全程本地运行，不联网、不上传。
>
> Shows an .ipa's declared minimum OS version, the binary's build-time minimum and the known strong-link dependency floor, checks compatibility with a target device OS, and detects packages whose version limit was lowered by re-signing tools. Runs fully offline.

> [!WARNING]
> 仅限个人学习、研究和个人使用。使用前请阅读 [免责声明](DISCLAIMER.md)。
> For personal study, research and personal use only. Please read the [Disclaimer](DISCLAIMER.md) first.

## 电脑端 / Desktop

### 功能 / Features

- 分别展示 Info.plist 声明版本、二进制 `LC_BUILD_VERSION` 版本和已知强链接系统框架/接口的下限 / shows the declared version, the binary build version and the known strong-link floor separately
- 目标系统自检：支持 / 改低 Info.plist 后可试 / 低于编译最低版本 / 强行安装会闪退 / target-OS check
- 识别 ESign、轻松签、Sideloadly、AltStore/SideStore 等工具“解除版本限制”留下的痕迹 / detects version-limit edits by re-signing tools
- 拖入文件夹批量汇总，支持 JSON 输出 / batch summaries and JSON output
- 离线网页版（iPhone / iPad Safari 也能用）/ offline web version that also works on iPhone / iPad

### 运行环境 / Requirements

- Windows 10 / 11（64 位）：`Install First.bat` 自动下载官方 Python 3.12 嵌入版 / downloads the official Python 3.12 embeddable runtime
- macOS / Linux：系统自带或自行安装的 `python3`（3.8+）/ `python3` 3.8+
- 网页版：任意现代浏览器 / any modern browser

### 安装 / Installation

1. 下载或克隆本仓库，解压到一个固定文件夹。/ Download or clone into a fixed folder.
2. 双击 `Install First.bat`：静默下载运行环境到 `runtime\`，并在桌面创建「iPA最低系统检测」快捷方式。结果写在 `install-result.txt`。/ Double-click `Install First.bat`; it silently installs the runtime and creates a desktop shortcut. The result is written to `install-result.txt`.

#### 静默安装 / 命令行 (Silent install / CLI)

无人值守运行安装（不弹出窗口），退出码 `0` 表示成功 / Unattended install without a window; exit code `0` means success:

```powershell
$p = Start-Process -FilePath $env:ComSpec -ArgumentList '/c','"Install First.bat"' -WorkingDirectory (Get-Location) -WindowStyle Hidden -Wait -PassThru
$p.ExitCode
Get-Content -Encoding UTF8 .\install-result.txt
```

设置环境变量 `INSTALL_FIRST_QUIET=1` 时，安装失败也不弹提示框。/ With `INSTALL_FIRST_QUIET=1`, no error popup is shown if the install fails.

命令行检测请直接运行 Python 并加 `--json`，结束后不会等待按键。/ For CLI checks, call Python directly with `--json`; it does not wait for a key press at the end.

```bat
runtime\python.exe app\ipa_minos.py 文件.ipa --json
```

退出码 / Exit codes：`0` 成功 / success；`1` 没有找到 `.ipa` 或分析失败 / no .ipa found or analysis failed；`2` 参数错误或没有指定文件 / bad argument or no file given。

### 使用 / Usage

- Windows：把一个或多个 `.ipa` 或文件夹拖到 `iPA最低系统检测.bat`（或桌面快捷方式）上；直接双击会弹出文件选择框。/ Drop .ipa files or folders on `iPA最低系统检测.bat`; double-click to pick files.
- macOS / Linux：`./iPA最低系统检测.command 文件.ipa` 或 `python3 app/ipa_minos.py 文件.ipa --target 16.5`
- 网页版 / Web：用浏览器打开 `web/ipa-minos.html`。
- 常用参数 / Options：`--target 16.5`、`--json`、`--no-hash`、`--no-color`、`--dialog`

原理说明见 / Technical notes: [docs/技术说明.md](docs/技术说明.md)

## iPhone / iPad 端（Scriptable + 快捷指令） / iPhone / iPad (Scriptable + shortcut)

在 iPhone / iPad 上检测 iPA 版本的方法。/ A way to check an iPA's version on iPhone / iPad.

运行环境：iOS / iPadOS 17 及以上，需要 Scriptable App 和「快捷指令」。/ Requirements: iOS / iPadOS 17 or later, with the Scriptable app and Shortcuts.

### 安装 / Install

1. 从 App Store 安装 [Scriptable](https://apps.apple.com/app/scriptable/id1405459188)。/ Install [Scriptable](https://apps.apple.com/app/scriptable/id1405459188) from the App Store.
2. 在 iPhone / iPad 上点按 [IPA最低系统检测.scriptable](https://github.com/Luc1a4/ipa-minos-check/releases/latest/download/ipa-minos-check.scriptable) 下载脚本，在「文件」App 里找到下载的文件，点分享，选择 Scriptable，即可导入。脚本名保持「IPA最低系统检测」，快捷指令按这个名字调用它。/ On your iPhone / iPad, tap [IPA最低系统检测.scriptable](https://github.com/Luc1a4/ipa-minos-check/releases/latest/download/ipa-minos-check.scriptable) to download the script. In the Files app, find the downloaded file, tap Share and choose Scriptable to import it. Keep the script name "IPA最低系统检测"; the shortcut calls the script by this name.
3. 在 iPhone / iPad 上打开快捷指令链接，点「添加快捷指令」：[Check iPA Support Version](https://www.icloud.com/shortcuts/ba615af5fe104668b9c9badef537b6a1)。添加后它会自动出现在分享菜单里（可能要滑到分享菜单的最下方才能看到）。/ Open the shortcut link on the device and tap "Add Shortcut": [Check iPA Support Version](https://www.icloud.com/shortcuts/ba615af5fe104668b9c9badef537b6a1). After you add it, it appears in the share sheet automatically (you may need to scroll to the bottom of the share sheet).

### 使用 / Use

在「文件」App 里找到 `.ipa`，点分享 → 选择「Check iPA Support Version」。检测完成后会预览报告。/ In the Files app, tap Share on an `.ipa` → choose "Check iPA Support Version". The report is previewed when the check finishes.

- 快捷指令先解压 iPA，再在后台运行脚本；文件较大时会自动打开 Scriptable 在前台继续。/ The shortcut extracts the iPA and runs the script in the background; for larger files it opens Scriptable to continue in the foreground.
- 提示文件很多、请再运行一次时，对同一个 iPA 再运行一次快捷指令，会接着上次的进度继续。/ If a message says the iPA has many files and asks you to run again, run the shortcut again on the same iPA; it continues from where it stopped.
- 前台继续时，快捷指令从 iCloud Drive › Scriptable 读取报告，请为 Scriptable 打开 iCloud Drive。/ When continuing in the foreground, the shortcut reads the report from iCloud Drive › Scriptable, so enable iCloud Drive for Scriptable.
- 直接在 Scriptable 里运行脚本（不经过快捷指令）时，会弹出文件选择框。/ Running the script directly in Scriptable (without the shortcut) opens a file picker.

### 检查范围 / Scope

- 通过快捷指令检测时，快捷指令会先解压 iPA，脚本对解压后的文件做精简检查：只读取 Info.plist、`_CodeSignature/CodeResources`、描述文件、各 bundle 的可执行文件和 `.dylib`；代码页哈希只校验 minos 所在的页，不校验资源文件哈希（相当于电脑端 `--no-hash`）。/ When checking through the shortcut, the shortcut extracts the iPA first and the script runs a lite check on the extracted files: it reads only Info.plist, `_CodeSignature/CodeResources`, the provisioning profile, each bundle's executable and `.dylib` files; code-page hashes are verified only for the page containing minos, and resource file hashes are not verified (equivalent to the desktop `--no-hash`).
- 在 Scriptable 里直接选择 iPA 时，5 MB 以内的 iPA 做完整检查，结果与电脑端一致。/ When you pick an iPA directly in Scriptable, iPAs up to 5 MB get a full check, with the same result as the desktop version.
- 单个二进制超过大小上限会跳过（后台 30 MB，前台 400 MB）。需要完整检查时请用电脑端或网页版。/ A single binary over the size limit is skipped (30 MB in the background, 400 MB in the foreground). For a full check, use the desktop or web version.

## 目录结构 / Project structure

```text
.
├── Install First.bat          一键安装环境 / one-click installer
├── iPA最低系统检测.bat         Windows 启动程序 / Windows launcher
├── iPA最低系统检测.command     macOS / Linux 启动程序 / launcher
├── app/ipa_minos.py           检测程序 / checker
├── web/ipa-minos.html         离线网页版 / offline web version
├── scripts/Deploy.ps1         安装脚本 / installer helper
├── docs/技术说明.md            技术说明 / technical notes
├── README.md  LICENSE  DISCLAIMER.md  THIRD_PARTY.md
```

电脑端：上表中的文件。/ Desktop: the files in the tree above.

iPhone / iPad 端：Scriptable 脚本 `IPA最低系统检测.scriptable` 只作为 GitHub Release 附件 `ipa-minos-check.scriptable` 提供，不在仓库里。/ iPhone / iPad: the Scriptable script `IPA最低系统检测.scriptable` is provided only as the GitHub Release asset `ipa-minos-check.scriptable`, not in the repository.

## 免责声明 / Disclaimer

本声明适用于本项目的电脑端（Windows / macOS / Linux 程序及离线网页版）和 iPhone / iPad 端（Scriptable 脚本及配套快捷指令）。

本项目仅供个人学习、研究和个人使用，不得用于商业用途或任何违法用途。

- 本项目按“原样”提供，不提供任何明示或默示的担保，包括但不限于适销性、特定用途适用性和不侵权的担保。
- 使用者自行承担使用本项目产生的一切后果和风险（包括数据丢失、设备异常、账号或服务受限等），作者和贡献者不承担任何责任。
- 使用者应遵守所在地的法律法规，以及本项目涉及的第三方软件、网站、设备和服务的使用条款。
- 本项目与文中提到的任何公司、产品或服务均无关联，也未获得其认可；相关商标归各自所有者所有。
- 下载、复制、运行或修改本项目，即表示你已阅读并同意本声明。

This disclaimer applies to the desktop version of this project (the Windows / macOS / Linux program and the offline web version) and the iPhone / iPad version (the Scriptable script and the accompanying shortcut).

This project is for personal study, research and personal use only. It must not be used commercially or for any unlawful purpose.

- The project is provided "AS IS", without warranty of any kind, express or implied, including but not limited to merchantability, fitness for a particular purpose and non-infringement.
- You use it entirely at your own risk (including data loss, device problems, or restrictions on accounts or services). The authors and contributors accept no liability.
- You must comply with the laws where you live and with the terms of every third-party software, website, device and service this project touches.
- This project is not affiliated with or endorsed by any company, product or service it mentions; all trademarks belong to their owners.
- By downloading, copying, running or modifying this project you confirm that you have read and accept this disclaimer.

完整内容见 / Full text: [DISCLAIMER.md](DISCLAIMER.md)

## 第三方开源声明与致谢 / Third-party notices & acknowledgements

感谢 Python 软件基金会提供的 Python 运行环境（安装时从官方下载，不随仓库分发）。/ Thanks to the Python Software Foundation for the Python runtime (downloaded at install time).

iPhone / iPad 端使用 Scriptable（作者 Simon B. Støvring，https://scriptable.app）和 Apple 的「快捷指令」App，由用户自行安装，不随本项目分发。/ The iPhone / iPad version uses Scriptable (by Simon B. Støvring, https://scriptable.app) and Apple's Shortcuts app, which the user installs; neither is distributed with this project.

详细清单、来源和许可证见 / Details, sources and licenses: [THIRD_PARTY.md](THIRD_PARTY.md)

## 许可证 / License

本项目自有代码以 [MIT License](LICENSE) 发布；第三方组件遵循各自的许可证。
The project's own code is released under the [MIT License](LICENSE); third-party components keep their own licenses.
