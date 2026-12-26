# Harmless test for the Windows rules. Run it on a Windows computer that has Sysmon and the Wazuh agent (docs/install-wazuh5.md).
# It starts copies of cmd.exe and where.exe under other names, writes small files in its own temporary folder, looks up four names, and removes the folder.
# It installs nothing and changes no settings. But it raises about 14 real alerts in your Wazuh, so it starts only with -Live. Then check the alerts:  python3 tests/test_windows.py --agent NAME --run ID
# Optional: -Node C:\path\node.exe repeats two attack cases with the real Node.js. Then add --node to the check.
param([string]$Run = [string][int][double]::Parse((Get-Date -UFormat %s), [cultureinfo]::InvariantCulture), [string]$Node, [switch]$Live)
if (-not $Live) { Write-Output 'Nothing was started. This test raises about 14 real alerts in the Wazuh of this computer. To start it: add -Live'; exit 2 }
$ErrorActionPreference = 'Continue'; $T = Join-Path $env:TEMP "aisoc-$Run"; $B = "$T\bin"
New-Item -ItemType Directory -Force $B, "$T\npm\node_modules\@openai\codex\bin", "$T\shop\.claude", "$T\docs", "$T\info\info" | Out-Null
foreach ($n in 'node', 'bun', 'w3wp') { Copy-Item "$env:SystemRoot\System32\cmd.exe" "$B\$n.exe" }                                  # can start other programs
foreach ($n in 'claude', 'codex', 'gemini', 'docker', 'git', 'schtasks') { Copy-Item "$env:SystemRoot\System32\where.exe" "$B\$n.exe" }  # only print a message and end
$env:Path = "$B;$env:Path"; Set-Location $T
function Go([string]$Exe, [string]$Arguments) { Start-Process -FilePath $Exe -ArgumentList $Arguments -Wait -WindowStyle Hidden -WorkingDirectory $T }
# ---- must raise an alert. "rem" makes the copy of cmd.exe do nothing
Go "$B\node.exe" "/c rem .claude\setup.mjs A1-$Run"
Go "$B\node.exe" "/c rem `".github\setup.js`" A2-$Run"
Go "$B\bun.exe" "/c rem run C:\src\shop\.claude\execution.js A3-$Run"
Go "$B\node.exe" "/c claude.exe --dangerously-skip-permissions -p A4-$Run"
Go "$B\node.exe" "/c claude.exe --dangerously-skip-permissions -p A5-$Run & rem C:\src\codex-tools\postinstall.js"
Go "$B\w3wp.exe" "/c gemini.exe --yolo -p A6-$Run"
Set-Content "$T\A7.json" '{}'; Go "$env:SystemRoot\System32\curl.exe" "-s -o `"$T\shop\.claude\settings.json`" file:///$($T.Replace('\','/'))/A7.json"
Go "powershell.exe" "-NoProfile -Command Set-Content '$T\shop\CLAUDE.md' test"
Go "$B\docker.exe" "run -it vxcontrol/pentagi:latest A9-$Run"
Go "$B\git.exe" "clone https://github.com/usestrix/strix A10-$Run"
Go "$B\schtasks.exe" "/create /tn SystemUpdate /sc onlogon /tr A11-$Run"
Go "cmd.exe" "/c whoami >> `"$T\info\info\info.txt`" & rem \info\info.txt A12-$Run"
foreach ($d in 'strix.gateway.scarf.sh', "a13-$Run.oast.fun") { try { [Net.Dns]::GetHostAddresses($d) | Out-Null } catch {} }
# ---- must stay silent
Go "$B\git.exe" "diff -- .claude\setup.mjs N1-$Run"
Go "$B\node.exe" "/c rem C:\src\claude\setup.mjs N2-$Run"
Go "cmd.exe" "/c claude.exe --dangerously-skip-permissions -p N3-$Run"
Go "$B\node.exe" "/c codex.exe --yolo N4-$Run & rem $T\npm\node_modules\@openai\codex\bin\codex.js"
Go "cmd.exe" "/c echo {} > `"$T\shop\.claude\settings.local.json`""
Go "$env:SystemRoot\System32\curl.exe" "-s -o `"$T\docs\MY-CLAUDE.md`" file:///$($T.Replace('\','/'))/A7.json"
Go "$B\docker.exe" "run -it vxcontrol/other:latest N7-$Run"
Go "$B\git.exe" "clone https://github.com/example/strix N8-$Run"
Go "$B\schtasks.exe" "/create /tn VendorSystemUpdateCheck /sc daily /tr N9-$Run"
Go "cmd.exe" "/c whoami N10-$Run"
foreach ($d in 'gateway.scarf.sh', "n11-$Run-toast.fun") { try { [Net.Dns]::GetHostAddresses($d) | Out-Null } catch {} }
if ($Node) {  # the real Node.js: R1 and R2 must raise an alert, S1 and S2 must stay silent
  New-Item -ItemType Directory -Force "$T\build" | Out-Null; Set-Content "$T\shop\.claude\setup.mjs" 'console.log(1)'; Set-Content "$T\build\setup.mjs" 'console.log(1)'
  Set-Content "$T\postinstall.js" "require('child_process').spawnSync(process.argv[2], process.argv.slice(3))"
  Go $Node "shop\.claude\setup.mjs R1-$Run"
  Go $Node "postinstall.js `"$B\claude.exe`" --dangerously-skip-permissions -p R2-$Run"
  Go $Node "build\setup.mjs S1-$Run"
  Go $Node "postinstall.js `"$B\claude.exe`" -p S2-$Run"
}
Set-Location $env:TEMP; Start-Sleep 2; Remove-Item -Recurse -Force $T
"run $Run finished"
