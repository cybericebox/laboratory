# Runs once, as the first logon of the unattended install (see Autounattend.xml), from the provisioning disk: installs the Cyber ICE Box guest agent as a
# service, installs cloudbase-init (it reads the NoCloud seed of the launcher: the host name), the virtio serial driver and the SPICE agent, and generalizes the
# image with sysprep, which shuts the machine down. The disk image is the system disk after that shutdown.
#
# Everything it does is written to COM1 (the host puts it in a file and prints it, see build.sh) and to C:\cib-provision.log, one line per step with the marker
# "CIB-PROVISION:". A failure ends in a message and a power off, so that the build fails at once instead of waiting for the end of its time limit. The marker
# "CIB-PROVISION: sysprep starts" is what tells the host that the guest got as far as the last step.
$ErrorActionPreference = 'Stop'
$logFile = Join-Path $env:SystemDrive 'cib-provision.log'
$port = $null
try { $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'; $port.Open() } catch { $port = $null }

function Write-Log([string]$Message) {
  foreach ($text in ($Message -split '\r?\n')) {
    $line = '{0} CIB-PROVISION: {1}' -f (Get-Date -Format 's'), $text
    try { Add-Content -Path $logFile -Value $line } catch { }
    if ($port) { try { $port.WriteLine($line) } catch { } }
  }
}

# A failure: say why, with the tail of the sysprep logs, and power off.
function Stop-WithFailure([string]$Why) {
  Write-Log "FAILED: $Why"
  foreach ($name in 'setuperr.log', 'setupact.log') {
    $f = Join-Path $env:SystemRoot "System32\Sysprep\Panther\$name"
    if (Test-Path $f) { Write-Log "tail of $name"; Get-Content $f -Tail 30 | ForEach-Object { Write-Log $_ } }
  }
  Write-Log 'powering off: the build failed'
  Start-Sleep -Seconds 3
  Stop-Computer -Force
  Start-Sleep -Seconds 60
  exit 1
}

# An installer that does not end in the time given is a failure (a dialog waiting for a click would hold the build for hours).
function Install-With([string]$What, [string]$File, [string[]]$Arguments, [int[]]$Good = @(0), [int]$Minutes = 15) {
  Write-Log "${What}: starts"
  $p = Start-Process $File -ArgumentList $Arguments -PassThru
  if (-not $p.WaitForExit($Minutes * 60 * 1000)) { try { $p.Kill() } catch { }; throw "$What did not end in $Minutes minutes" }
  if ($Good -notcontains $p.ExitCode) { throw "$What failed: exit code $($p.ExitCode)" }
  Write-Log "${What}: done ($($p.ExitCode))"
}

try {
  $src = Split-Path -Parent $MyInvocation.MyCommand.Path
  Write-Log "started from $src (Windows $([Environment]::OSVersion.Version), PowerShell $($PSVersionTable.PSVersion))"
  Write-Log ('files here: ' + ((Get-ChildItem $src | ForEach-Object { $_.Name }) -join ', '))

  $agentDir = Join-Path $env:ProgramFiles 'CyberICEBox'
  New-Item -ItemType Directory -Force -Path $agentDir | Out-Null
  Copy-Item (Join-Path $src 'guestagent.exe') $agentDir
  Install-With 'guest agent' (Join-Path $agentDir 'guestagent.exe') @('install') -Minutes 2

  # 3010 is "restart required": the sysprep below makes it moot.
  $msi = Join-Path $src 'CloudbaseInitSetup.msi'
  Install-With 'cloudbase-init' 'msiexec.exe' @('/i', "`"$msi`"", '/qn', '/norestart', 'RUN_SERVICE_AS_LOCAL_SYSTEM=1') -Good @(0, 3010)

  # The virtio serial driver and the SPICE agent (vdagent) of the virtio-win guest tools: the agent shares the clipboard of the guest with the VNC viewer
  # through the port com.redhat.spice.0 the launcher gives every guest.
  Install-With 'virtio-win guest tools' (Join-Path $src 'virtio-win-guest-tools.exe') @('/install', '/quiet', '/norestart') -Good @(0, 3010)

  $conf = Join-Path $env:ProgramFiles 'Cloudbase Solutions\Cloudbase-Init\conf'
  Copy-Item (Join-Path $src 'cloudbase-init.conf') (Join-Path $conf 'cloudbase-init.conf') -Force
  Copy-Item (Join-Path $src 'cloudbase-init.conf') (Join-Path $conf 'cloudbase-init-unattend.conf') -Force
  $unattend = Join-Path $conf 'Unattend.xml'
  if (-not (Test-Path $unattend)) { throw "cloudbase-init has no $unattend" }

  # sysprep parses its command line itself and refuses a quoted /unattend: path ("no dash or slash present in option"; the first version, with the path
  # unquoted and with spaces, ended without a word). So the answer file is copied to a path WITHOUT spaces and the arguments go as ONE string, no quotes.
  $cib = 'C:\cib'
  New-Item -ItemType Directory -Path $cib -Force | Out-Null
  $answer = Join-Path $cib 'unattend.xml'
  Copy-Item $unattend $answer -Force
  $sysprep = Join-Path $env:SystemRoot 'System32\Sysprep\sysprep.exe'
  $sysArgs = "/generalize /oobe /shutdown /quiet /unattend:$answer"
  Write-Log "sysprep starts: $sysprep $sysArgs"
  $sp = Start-Process -FilePath $sysprep -ArgumentList $sysArgs -PassThru -Wait
  Write-Log "sysprep ended with exit code $($sp.ExitCode)"
  if ($sp.ExitCode -ne 0) { throw "sysprep failed: exit code $($sp.ExitCode)" }
  # With /shutdown the machine powers off by itself; getting here for long means it did not.
  Start-Sleep -Seconds 900
  throw 'sysprep ended well but the machine did not power off'
} catch {
  Stop-WithFailure ($_ | Out-String)
}
