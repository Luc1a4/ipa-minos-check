# 第三方开源声明与致谢 / Third-party notices & acknowledgements

本仓库不包含任何第三方源码或二进制文件；GitHub Release 的完整项目压缩包附带官方 Python 3.12 嵌入版运行环境（`runtime/`，内含其 `LICENSE.txt`）。/ This repository contains no third-party source code or binaries; the complete project zip on the GitHub Release bundles the official Python 3.12 embeddable runtime (`runtime/`, including its `LICENSE.txt`).

| 组件 / Component | 来源 / Source | 作者 / Author | 许可证 / License | 用途 / Use |
|---|---|---|---|---|
| Python 3.12 embeddable package（Windows 嵌入版） | https://www.python.org/downloads/windows/ | Python Software Foundation | PSF License Agreement (Python 3.12) | 由 `Install First.bat` 在缺少时从官方网站下载到 `runtime/`；附带在完整项目压缩包中 / downloaded by `Install First.bat` into `runtime/` if missing; bundled in the complete project zip |
| OpenSSL 3.0（`libssl-3.dll`、`libcrypto-3.dll`） | https://www.openssl.org/ | OpenSSL Project | Apache License 2.0 | Python 嵌入版自带，仅随完整项目压缩包分发 / shipped inside the Python embeddable package, only in the complete project zip |
| Microsoft Visual C++ Runtime（`vcruntime140.dll`、`vcruntime140_1.dll`） | https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist | Microsoft | Microsoft 可再分发代码许可 / Microsoft Distributable Code terms | Python 嵌入版自带，仅随完整项目压缩包分发 / shipped inside the Python embeddable package, only in the complete project zip |

版本兼容数据参考了 Apple 公开的开发者文档与 SDK 可用性标注。/ API availability data is based on Apple's public developer documentation and SDK availability annotations.

iPhone / iPad 端需要用户自行安装 Scriptable（作者 Simon B. Støvring，https://scriptable.app）和 Apple 的「快捷指令」App；这两个 App 不随本项目分发。/ The iPhone / iPad version requires Scriptable (by Simon B. Støvring, https://scriptable.app) and Apple's Shortcuts app, which the user installs; neither is distributed with this project.

感谢 Python 软件基金会和 Python 社区。/ Thanks to the Python Software Foundation and the Python community.

Python 的许可证全文见 / Full Python license: https://docs.python.org/3.12/license.html （下载的运行环境中也附带 `LICENSE.txt` / also shipped as `runtime/LICENSE.txt` after installation）。
