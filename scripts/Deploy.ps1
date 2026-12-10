# iPA最低系统检测 - Install First: downloads the official Python 3.12 embeddable runtime into .\runtime and creates a desktop shortcut.
# Silent, idempotent, no admin, no registry writes.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Root = Split-Path -Parent $PSScriptRoot
$Result = Join-Path $Root 'install-result.txt'
function Write-Result([int]$Code, [string]$Text) {
    [IO.File]::WriteAllText($Result, $Text.Trim() + [Environment]::NewLine, (New-Object Text.UTF8Encoding $true))
    if ($Code -ne 0 -and -not $env:INSTALL_FIRST_QUIET) {
        try { Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show($Text, 'Install First') } catch {}
    }
    exit $Code
}
function New-DesktopShortcut([string]$Name, [string]$Target, [string]$Icon = '') {
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) ($Name + '.lnk')))
    $s.TargetPath = $Target; $s.WorkingDirectory = $Root
    if ($Icon) { $s.IconLocation = $Icon }
    $s.Save()
}

try {
    if (-not [Environment]::Is64BitOperatingSystem) { Write-Result 1 'FAIL: 需要 64 位 Windows 10/11。 / 64-bit Windows 10/11 is required.' }
    $rt = Join-Path $Root 'runtime'; $py = Join-Path $rt 'python.exe'
    if (-not (Test-Path -LiteralPath $py -PathType Leaf)) {
        $ver = '3.12.10'; $file = "python-$ver-embed-amd64.zip"
        $urls = @("https://www.python.org/ftp/python/$ver/$file", "https://registry.npmmirror.com/-/binary/python/$ver/$file", "https://mirrors.huaweicloud.com/python/$ver/$file")
        $zip = Join-Path $Root ('runtime-download-' + [Guid]::NewGuid().ToString('N') + '.zip')
        try {
            $ok = $false
            foreach ($u in $urls) { try { Invoke-WebRequest -Uri $u -OutFile $zip -UseBasicParsing -TimeoutSec 300; $ok = $true; break } catch {} }
            if (-not $ok) { Write-Result 1 'FAIL: 无法下载 Python 运行环境，请检查网络后重试。 / Could not download the Python runtime; check the network and retry.' }
            New-Item -ItemType Directory -Force -Path $rt | Out-Null
            Expand-Archive -LiteralPath $zip -DestinationPath $rt -Force
        } finally { if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force } }
    }
    $chk = & $py -c "import zipfile,plistlib,hashlib,json,ctypes;print('ok')" 2>$null
    if ($LASTEXITCODE -ne 0 -or $chk -ne 'ok') { Write-Result 1 'FAIL: 运行环境无法启动。 / The runtime does not start.' }
    New-DesktopShortcut 'iPA最低系统检测' (Join-Path $Root 'iPA最低系统检测.bat') "$env:SystemRoot\System32\imageres.dll,2"
    Write-Result 0 'OK: 安装完成。把 iPA 拖到桌面「iPA最低系统检测」图标上即可。 / Installed. Drop iPA files on the desktop shortcut.'
} catch { Write-Result 1 ('FAIL: ' + $_.Exception.Message) }
