# Runs once, as the first logon of the unattended install (see Autounattend.xml), from the provisioning disk: installs the Cyber ICE Box guest agent as a
# service, installs cloudbase-init (it reads the NoCloud seed of the launcher: the host name), and generalizes the image with sysprep, which shuts the machine
# down. The disk image is the system disk after that shutdown.
$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path

$agentDir = Join-Path $env:ProgramFiles 'CyberICEBox'
New-Item -ItemType Directory -Force -Path $agentDir | Out-Null
Copy-Item (Join-Path $src 'guestagent.exe') $agentDir
& (Join-Path $agentDir 'guestagent.exe') install
if ($LASTEXITCODE -ne 0) { throw "guestagent install failed: $LASTEXITCODE" }

$msi = Join-Path $src 'CloudbaseInitSetup.msi'
$p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', 'RUN_SERVICE_AS_LOCAL_SYSTEM=1' -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "cloudbase-init install failed: $($p.ExitCode)" }
$conf = Join-Path ${env:ProgramFiles} 'Cloudbase Solutions\Cloudbase-Init\conf'
Copy-Item (Join-Path $src 'cloudbase-init.conf') (Join-Path $conf 'cloudbase-init.conf') -Force
Copy-Item (Join-Path $src 'cloudbase-init.conf') (Join-Path $conf 'cloudbase-init-unattend.conf') -Force

& (Join-Path $env:SystemRoot 'System32\Sysprep\sysprep.exe') /generalize /oobe /shutdown /quiet /unattend:(Join-Path $conf 'Unattend.xml')
