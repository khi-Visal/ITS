# ITS PRO — Smart IT Support, Network & CCTV Engineering Suite

<p align="left">
  <img src="src/ITS/Assets/its_256.png" width="84" alt="ITS Logo"/>
</p>

**ITS PRO (`ITS.exe`)** គឺជាឈុតកម្មវិធី Portable IT Support គ្រប់ជំនាញសម្រាប់ការងារជាក់ស្ដែងប្រចាំថ្ងៃ (មិនចាំបាច់ Install មិនបាច់ដំឡើង .NET បន្ថែម) ដែលរចនាឡើងជាភាសា **ខ្មែរ / English** ជាមួយប្រព័ន្ធការពារឯកសារសំខាន់ៗ **Zero-Data-Loss (`SafetyGuard`)**។

---

## ⚡ ដំណើរការតាម `CMD` ១ បន្ទាត់ពី GitHub Releases (មិនបាច់ផ្ញើ File តាម Chat)

បើក `CMD` ឬ `Win + R` លើម៉ាស៊ីនអតិថិជន រួចវាយពាក្យបញ្ជាខាងក្រោម៖

```cmd
curl -fL "https://github.com/khi-Visal/ITS/releases/latest/download/ITS.exe" -o "%TEMP%\ITS.exe" && start "" "%TEMP%\ITS.exe"
```

**ផ្ទៀងផ្ទាត់ SHA-256 Hash មុនបើក (សម្រាប់តម្លាភាពខ្ពស់)**៖
```cmd
curl -fL "https://github.com/khi-Visal/ITS/releases/latest/download/ITS.exe" -o "%TEMP%\ITS.exe" && certutil -hashfile "%TEMP%\ITS.exe" SHA256 && start "" "%TEMP%\ITS.exe"
```

---

## 🛠️ មុខងារទាំង ៦ ជំនាញស្នូល

1. **🩺⚡ IT Support Specialist / IT Technician (`Auto-Diagnose` + `32 Quick Repairs`)**
   - ស្កេនរកបញ្ហាស្វ័យប្រវត្តិ (Read-Only) និងតាមដាន CPU %, RAM %, Uptime, Network Latency **Real-Time (`● LIVE`)** រៀងរាល់ ១.៥ វិនាទី។
   - មុខងារជួសជុលរហ័ស ៣២ មុខងារ (`Temp + Prefetch`, `Flush DNS`, `Disable Proxy`, `Restart Explorer / Icon Cache`, `Audio / Bluetooth / Search`, `Sync Time`, `SFC / DISM`) ដោយមិនបិទកម្មវិធី។
2. **🖥️ Desktop Support Engineer**
   - ពិនិត្យ Domain / Workgroup / Entra ID (`dsregcmd`), Local Administrators, Mapped Drives, Installed Printers។
   - សម្អាត `Teams Cache`, `Outlook RoamCache` (ការពារ `.OST/.PST`), `gpupdate /force`, `Print Spooler`, `Serial Number / BIOS / License / BitLocker`, `CHKDSK C: /scan`, `Cleanmgr`, និង **BSOD Crash Analyzer**។
3. **🌐 Network Administrator**
   - **Steady-State Speed & ISP Test** (Download/Upload Mbps, Ping/Jitter, Public IP, ISP)។
   - **LAN / ARP Scanner (`/24`)** (IP, Hostname, MAC, OUI Vendor), **Traceroute**, **DNS Lookup (`A/MX/NS/TXT/CNAME/PTR`)**, **Port Scanner**, **Route Table**, និងតារាង **Listening TCP Ports (Process + PID)**។
4. **📦 Software & Tools**
   - បញ្ជីកម្មវិធីដំឡើងលើម៉ាស៊ីន + Search + Export CSV, **Windows Services Inspector**, **Winget Outdated Apps**, និងផ្លូវកាត់បើកឧបករណ៍ Windows (`devmgmt`, `diskmgmt`, `services.msc`, `eventvwr`, `mstsc`, `resmon`)។
5. **📘 Network Basic**
   - ម៉ាស៊ីនគណនា **IPv4 Subnet / CIDR**, ស្តង់ដារពណ៌ខ្សែ **RJ45 T568B vs T568A**, **OSI 7-Layer**, និង **CLI Commands Cheat-Sheet**។
6. **📹 CCTV & IP Camera Specialist**
   - ស្កេនរក IP Camera & NVR ក្នុង LAN (`554`, `8000`, `37777`, `3702`, `34567` + MAC OUI), **RTSP OPTIONS Probe** & URL Generator (`Hikvision`, `Dahua`, `Uniview`, `Tapo`, `Reolink`, `Axis`), គណនា **HDD Storage (TB)** និង **PoE Switch Budget (W)**។

---

## 🔒 ប្រព័ន្ធការពារឯកសារសំខាន់ (`SafetyGuard`)
- ការសម្អាត Temp/Prefetch កំណត់ផ្លូវច្បាស់លាស់តែក្នុង `%TEMP%`, `C:\Windows\Temp`, និង `C:\Windows\Prefetch` (រក្សា `Layout.ini`) ហើយ **Block ១០០%** មិនប៉ះពាល់ `Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, និង `OneDrive` ឡើយ។
- រក្សាទុក Backup ដោយស្វ័យប្រវត្តិក្នុង `%LocalAppData%\ITS\Vault` មុនពេល Quarantine ឬស្តារ `hosts`។

---

## 🤖 របៀបប្រើ GitHub Free ដើម្បី Build & Release ស្វ័យប្រវត្តិ

1. បង្កើត Public Repository ថ្មីមួយនៅលើ **GitHub** (ឥតគិតថ្លៃ)។
2. Push កូដទាំងអស់ឡើង GitHub (`main` branch)៖
   ```bash
   git init
   git add .
   git commit -m "Initial commit: ITS PRO v3.0"
   git branch -M main
   git remote add origin https://github.com/khi-Visal/ITS.git
   git push -u origin main
   ```
3. បង្កើត Release ដំបូងដោយស្វ័យប្រវត្តិ (Push Tag `v3.0.0`)៖
   ```bash
   git tag v3.0.0
   git push origin v3.0.0
   ```
   GitHub Actions (`.github/workflows/release.yml`) នឹង Run តេស្ត Compile `ITS.exe` (`win-x64` standalone), បង្កើត `ITS.exe.sha256`, ហើយ Upload ចូល **GitHub Releases** ដោយស្វ័យប្រវត្តិ (ព្រមទាំងភ្ជាប់ `docs/ITS_User_Guide.pdf`)!

---

## 💻 Build & Test ដោយខ្លួនឯង (Local Development)

```powershell
# Run verification checks
dotnet run --project tests\ITS.Verify\ITS.Verify.csproj

# Publish standalone single-file ITS.exe
dotnet publish src\ITS\ITS.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
  -o dist
```
