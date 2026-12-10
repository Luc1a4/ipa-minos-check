#!/bin/sh
# macOS / Linux：把一个或多个 iPA / 文件夹拖到终端窗口里，或运行  ./iPA最低系统检测.command 文件.ipa
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "没找到 python3。macOS 请在终端运行 xcode-select --install，或到 https://www.python.org/downloads/ 安装。"
  exit 1
fi
if [ $# -eq 0 ]; then
  printf "请把 iPA 文件或文件夹拖进这个窗口，然后按回车："
  read -r line
  if [ -z "$line" ]; then
    exit 0
  fi
  eval "set -- $line"
fi
python3 app/ipa_minos.py "$@"
