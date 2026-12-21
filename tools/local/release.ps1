# Seamline: a version built on the user's machines (S-04, as Cleis D-188), run on the PC:
#   Linux servers + QNAP + the archive's layout (WSL), the Windows server (PC) and the macOS
#   servers (iMac over SSH, host `imac` in ~/.ssh/config) at the same time, then the archive
#   (WSL), SHA256SUMS and the DRAFT release (gh, published by a person). The tag must exist
#   already (tag.yml, author Claude).
# Usage: release.ps1 -Version vX.Y.Z [-NoDraft] [-Mac imac-wifi]
# Output: C:\MATV_LOCAL\_Interne\Seamline\ci\versions\<version>\dist\ (Cleis tools/local/tidy.ps1)
param([Parameter(Mandatory)] [string] $Version, [switch] $NoDraft, [string] $Mac = 'mac-build')
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$ci = 'C:\MATV_LOCAL\_Interne\Seamline\ci'
$out = "$ci\versions\$Version"
$gh = 'C:\Program Files\GitHub CLI\gh.exe'
$repo = 'matv-studio/Seamline'
$imacRepo = 'Documents/MATV_LOCAL/Seamline/seamline'
$wslDistro = 'Ubuntu-22.04'
$env:CARGO_TERM_PROGRESS_WHEN = 'always'; $env:CARGO_TERM_PROGRESS_WIDTH = '100'
function Step([string] $what) { Write-Output "== $(Get-Date -Format HH:mm:ss) $what" }
function Check([string] $what) { if ($LASTEXITCODE -ne 0) { throw "failed: $what (exit $LASTEXITCODE)" } }

if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw 'version must be vX.Y.Z' }
$sha = (& $gh api "repos/$repo/commits/$Version" --jq .sha).Trim(); Check "tag $Version on GitHub"
$short = $sha.Substring(0, 7)
Step "$Version = $short"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force "$out\dist", "$out\win-server", "$out\mac-server\macos-x64", "$out\mac-server\macos-arm64" | Out-Null

Step 'Linux (WSL)'
$env:WSL_UTF8 = '1'
function Wait-Wsl {
  for ($i = 0; $i -lt 20; $i++) {
    $probe = (& wsl.exe -d $wslDistro -u root -- true 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0) { return }
    if ($probe -notmatch 'SHARING_VIOLATION') { Write-Output $probe; return }
    Start-Sleep 30
  }
}
function WslPath([string] $p) { '/mnt/' + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') }
Wait-Wsl
New-Item -ItemType Directory -Force "$ci\scripts" | Out-Null
Copy-Item "$here\linux-build.sh" "$ci\scripts\linux-build.sh" -Force
wsl.exe -d $wslDistro --cd ~ -u root -- bash -lc "bash '$(WslPath $ci)/scripts/linux-build.sh' $sha '$(WslPath $out)'"
Check 'Linux build'

# The macOS servers on the iMac while Windows builds on the PC.
$macJob = Start-Job -ArgumentList $Mac, $imacRepo, $sha, $out -ScriptBlock {
  param($Mac, $imacRepo, $sha, $out)
  $ErrorActionPreference = 'Continue'
  function Check([string] $what) { if ($LASTEXITCODE -ne 0) { throw "failed: $what (exit $LASTEXITCODE)" } }
  $cmd = "set -e; command -v cargo >/dev/null || . ~/.cargo/env; [ -d ~/$imacRepo/.git ] || git clone --quiet https://github.com/matv-studio/Seamline.git ~/$imacRepo; " +
    "cd ~/$imacRepo && git fetch --quiet --force --tags origin && git checkout --quiet --force $sha && " +
    "for t in aarch64-apple-darwin x86_64-apple-darwin; do cargo build --release -p seamline-server --locked --target `$t; " +
    "codesign --force --sign - --timestamp=none target/`$t/release/seamline-server; " +
    "if otool -L target/`$t/release/seamline-server | tail -n +2 | grep -vE '^\s+(/usr/lib/|/System/Library/)'; then echo 'needs a library outside the system'; exit 1; fi; done"
  ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=20 $Mac $cmd *>&1 | Out-File -Append -Encoding utf8 "$out\mac.log"
  Check 'macOS servers'
  scp -q "${Mac}:$imacRepo/target/aarch64-apple-darwin/release/seamline-server" "$out\mac-server\macos-arm64\seamline-server"; Check 'macos-arm64'
  scp -q "${Mac}:$imacRepo/target/x86_64-apple-darwin/release/seamline-server" "$out\mac-server\macos-x64\seamline-server"; Check 'macos-x64'
  'MAC-OK'
}

Step 'Windows (the iMac builds at the same time)'
$depot = "$ci\depot"
if (-not (Test-Path "$depot\.git")) { git clone --quiet "https://github.com/$repo.git" $depot; Check 'clone' }
git -C $depot fetch --quiet --force --tags origin; Check 'fetch'
git -C $depot checkout --quiet --force $sha; Check 'checkout'
Push-Location $depot
cargo build --release -p seamline-server --locked
$built = $LASTEXITCODE
Pop-Location
if ($built -ne 0) { Stop-Job $macJob; throw "failed: Windows build (exit $built)" }
# S-11: the server must start on a Windows without the Visual C++ runtime.
if (Select-String -Path "$depot\target\release\seamline-server.exe" -Pattern 'VCRUNTIME140.dll' -SimpleMatch -Quiet) {
  Stop-Job $macJob; throw 'seamline-server.exe needs VCRUNTIME140.dll (crt-static missing)'
}
Copy-Item "$depot\target\release\seamline-server.exe" "$out\win-server\seamline-server.exe"

Step 'Waiting for the iMac'
$macDone = @(Receive-Job $macJob -Wait -AutoRemoveJob 2>&1)
$macDone
if ($macDone -notcontains 'MAC-OK') { throw 'failed: macOS servers (see mac.log)' }

Step 'Server archive (WSL)'
Wait-Wsl
wsl.exe -d $wslDistro --cd ~ -u root -- bash -lc "bash '$(WslPath $ci)/scripts/linux-build.sh' archive $sha '$(WslPath $out)' '$(WslPath $out)/win-server' '$(WslPath $out)/mac-server'"
Check 'server archive'

Step 'SHA256SUMS'
$zip = "Seamline-Server-$($Version.Substring(1))-$short.zip"
if (-not (Test-Path "$out\dist\$zip")) { throw "missing: $zip" }
$lines = Get-ChildItem "$out\dist" -File | Where-Object { $_.Name -ne 'SHA256SUMS' } | Sort-Object Name |
  ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
[IO.File]::WriteAllText("$out\dist\SHA256SUMS", ($lines -join "`n") + "`n")
Get-Content "$out\dist\SHA256SUMS"

if ($NoDraft) { Step "OK (no draft): $out\dist"; exit 0 }
Step 'Draft release'
$held = & $gh api "repos/$repo/releases/tags/$Version" --jq .html_url 2>$null
if ($LASTEXITCODE -eq 0) { throw "a release already has ${Version}: $held (files left in $out\dist)" }
$notes = "$depot\docs\notes\$Version.md"
if (-not (Test-Path $notes)) { $notes = "$out\notes.md"; [IO.File]::WriteAllText($notes, "Draft: write the notes in docs/notes/$Version.md.`n") }
$files = (Get-ChildItem "$out\dist" -File).FullName
& $gh release create $Version @files --repo $repo --draft --verify-tag --title "Seamline $Version" --notes-file $notes
Check 'gh release create'
Step 'OK'
