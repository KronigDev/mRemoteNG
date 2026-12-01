# mRemoteNG (KronigDev)

A multi-protocol, tabbed remote connections manager for Windows: all your connections in one window.

This is a **private fork** of [mRemoteNG](https://github.com/mRemoteNG/mRemoteNG), maintained by KronigDev.
It is based on the upstream development line 1.78.2 and adds its own changes on top (see below and
[CHANGELOG.md](CHANGELOG.md)). It is not an official mRemoteNG release and is not supported by the upstream project.

## What is different in this fork

- **Encrypted connections, always.** The connections file is encrypted as a whole under a mandatory
  master password (AES-256-GCM, PBKDF2-HMAC-SHA256 with 600 000 iterations). There is no built-in default
  key any more, so a copied file cannot be read without the master password. The same file works on every PC
  where you know the master password.
- **Remember on this PC.** Optionally, the master password is remembered per PC and Windows user (DPAPI), so
  that PC does not ask again.
- **No secrets in clear anywhere else:** SQL storage, options, registry policies, AWS keys, PowerShell command
  lines, external tools and temporary PuTTY keys were hardened. Details:
  [master password how-to](mRemoteNGDocumentation/howtos/master_password.rst).
- Feature branches from upstream merged: Connect With Credentials, custom user fields, External Tools variable
  helper, host status indicator, terminal title as tab name, connection frame color fix, VNC cursor fix and others.

> **Note:** connection files saved by this fork use format 3.0. Older mRemoteNG versions, including the official
> releases, cannot open them.

## Features

Supported protocols:

* RDP (Remote Desktop Protocol)
* VNC (Virtual Network Computing)
* SSH (Secure Shell)
* Telnet
* HTTP/HTTPS
* rlogin
* Raw socket connections
* PowerShell remoting
* AnyDesk

General usage is described in the [mRemoteNG documentation](https://mremoteng.readthedocs.io/en/latest/)
(upstream) and in the [mRemoteNGDocumentation](mRemoteNGDocumentation) folder of this repository.

## Branches and releases

| Branch | Purpose |
|--------|---------|
| `dev`  | Development. All changes go here first. |
| `main` | Stable state, merged from `dev`. Default branch. |

The branches of the upstream project are kept as tags named `archive/<branch>`.

GitHub Actions:

* **CI Build and Test** (`.github/workflows/CI.yml`) builds the application and runs all tests on every push and
  pull request to `dev` and `main`.
* **Build_and_Release_mR-NB_MultiDeploy** (`.github/workflows/Build_mR-NB.yml`) builds all packages and
  publishes them as a GitHub release of this repository:
  * x64 and ARM64 ZIPs, each framework-dependent (FD) and self-contained (SC, portable)
  * the x64 MSI installer

  It runs on **every push to `main`** (a full release, marked as latest), on a push to `dev` whose commit
  message contains `NB release` (a nightly pre-release), and when started by hand.
  The binaries and the MSI are signed if the secrets `NB_SIGNING_CERT_BASE64` and `NB_SIGNING_CERT_PASSWORD` are set.
* **Update Changelog After Renovate PR Merge** adds dependency updates to the changelog.

## Installation

### Supported operating systems

* Windows 11
* Windows 10, version 1809 or later
* Windows Server 2019 / 2022 / 2025

x64 and ARM64 only.

### Requirements

* [Microsoft .NET Desktop Runtime 11.0](https://dotnet.microsoft.com/download/dotnet/11.0)
  (not needed for the self-contained ZIP)
* Microsoft Visual C++ Redistributable 2015–2026:
  [x64](https://aka.ms/vs/18/release/vc_redist.x64.exe) ·
  [ARM64](https://aka.ms/vs/18/release/vc_redist.arm64.exe)
* Microsoft Terminal Service Client 6.0 or later (for RDP)

### Download

Builds of this fork are published under **Releases** of this repository (every push to `main` makes one):

* `*-x64-Installer.msi` – installer (x64, needs administrator rights), needs the .NET 11 Desktop Runtime
* `*-FD.zip` – portable, framework-dependent, needs the .NET 11 Desktop Runtime
* `*-SC.zip` – portable, self-contained, runs without an installed runtime

For the ZIPs: unzip and start `mRemoteNG.exe`.

> The official mRemoteNG downloads (website, winget) install the upstream version, not this fork.

### Updates

*Help → Check for updates* (and the check at start) looks at the latest release of this repository:

* **Portable (`*-SC.zip`)** – downloads the new ZIP for your architecture; the SHA-512 checksum is verified.
* **Installed (MSI)** – downloads and installs the new MSI, but only if it is signed with the code-signing
  certificate configured in the release workflow (secrets `NB_SIGNING_CERT_BASE64`/`NB_SIGNING_CERT_PASSWORD`)
  and Windows trusts that certificate. Without one, no update is offered to the installed edition; install the new
  MSI by hand.

### Command line install (MSI)

The MSI can be installed from the command line:

`msiexec /i C:\Path\To\mRemoteNG-Installer.msi [/qn] [INSTALLDIR=value] [IGNOREPREREQUISITES=value] [/lv* <log path>]`

The installer installs **per machine** into `Program Files` and needs administrator rights. It creates a Start
menu entry and a desktop shortcut (both can be turned off in the feature selection). A per-user installation
without administrator rights is not supported.

| Argument/Property | Value | Description |
|-|-|-|
| /qn | | Runs the installer silently. |
| /lv* | log path | Writes a log file to the given location (quote paths with spaces). |
| INSTALLDIR | folder path | Installation directory (quote paths with spaces). |
| IGNOREPREREQUISITES | `0` or `1` | `1` continues even if a prerequisite check fails. |

### Uninstall

* Portable/ZIP: delete the folder.
* MSI: uninstall from *Settings → Apps*. If that is not possible, delete `%PROGRAMFILES%\mRemoteNG`, the
  mRemoteNG entry under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` and `HKLM\SOFTWARE\mRemoteNG`.
* Optional: user data in `%LOCALAPPDATA%\mRemoteNG` (includes the remembered master passwords of this PC) and
  connection files in `%APPDATA%\mRemoteNG`.

## Building

Build on Windows with the **Visual Studio 2026 MSBuild** (Visual Studio 2026 or Build Tools 2026 with the .NET
desktop build tools) and the **.NET 11 SDK**. `dotnet build` alone does not work, because the RDP COM references
need the Visual Studio MSBuild.

```powershell
dotnet tool install --global dotnet-t4
t4 mRemoteNG\Properties\AssemblyInfo.tt -P platformType=x64 -r:"mRemoteNG\libs\Microsoft.VisualStudio.Interop.dll"
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\18\BuildTools\MSBuild\Current\Bin\MSBuild.exe" mRemoteNGTests\mRemoteNGTests.csproj /p:Configuration=Release /p:Platform=x64
dotnet test mRemoteNGTests\mRemoteNGTests.csproj --no-build -c Release -p:Platform=x64
```

If Visual Studio is installed in another place, find its MSBuild with `vswhere.exe`. Do not commit the
`AssemblyInfo.cs` generated by the T4 step.

The application, libraries, plugins and tests target .NET 11. The WiX installer custom actions stay on
.NET Framework 4.8.1.

### Plugins

Plugins are built from a separate solution and loaded from the app's `Plugins` folder:

```powershell
dotnet build mRemoteNG.Plugins.sln -c Release -p:Platform=x64
```

See [README.plugins.md](README.plugins.md) for copying the plugin DLLs and the full workflow.

## License

mRemoteNG is licensed under the GNU General Public License v2.0, see [COPYING.txt](COPYING.txt).
This fork keeps that license. Credits for the original project go to the mRemoteNG team and contributors,
see [CREDITS.md](CREDITS.md).
