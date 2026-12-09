# Run in PowerShell as a normal user. Installs the prerequisites for Arcon development on Windows (+ Android).
#
# Only the toolchain is installed here; nothing in this script touches the repository or the network beyond winget.
$ErrorActionPreference = "Stop"

# .NET SDK: the version is pinned in global.json, this installs the 10.x line.
winget install --id Microsoft.DotNet.SDK.10 -e --accept-source-agreements --accept-package-agreements

winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements

# Inno Setup 6: only needed by scripts/build-installer.ps1 to produce the Windows setup executable.
winget install --id JRSoftware.InnoSetup -e --accept-source-agreements --accept-package-agreements

# Android head (roadmap 3.x): JDK 17 + the android workload. Both are optional for the desktop build.
winget install --id Microsoft.OpenJDK.17 -e --accept-source-agreements --accept-package-agreements
dotnet workload install android

Write-Host ""
Write-Host "Done. Open a NEW terminal, then:"
Write-Host "  dotnet build Arcon.sln"
Write-Host "  dotnet test Arcon.sln"
Write-Host "  dotnet run --project src/Arcon.Desktop"
Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1   # optional: packaged build"
