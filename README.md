# ITS PRO v4.0 — Cyber Defense, Smart IT Support, Network & CCTV Suite

<p align="left">
  <img src="src/ITS/Assets/its_256.png" width="84" alt="ITS Logo"/>
</p>

**ITS PRO v4.0 (`ITS.exe`)** គឺជាឈុតកម្មវិធី Portable IT Support & Cyber Anti-Hack គ្រប់ជំនាញសម្រាប់ការងារប្រចាំថ្ងៃ (មិនចាំបាច់ Install មិនក្លាយជា App ជាប់ម៉ាស៊ីនអតិថិជន) រចនាជាភាសា **ខ្មែរ / English** ជាមួយប្រអប់ស្វែងរករហ័ស **`Ctrl + K`** និងប្រព័ន្ធការពារឯកសារសំខាន់ **Zero-Data-Loss (`SafetyGuard`)**។

📩 **ទំនាក់ទំនង Telegram ផ្ទាល់**: [https://t.me/KHIVISAL](https://t.me/KHIVISAL) (`@KHIVISAL`)

---

## ⚡ ដំណើរការលើម៉ាស៊ីនអតិថិជនតាម Command ខ្លី (Auto SHA-256 Verify + Auto-Clean)

### ១. Command ខ្លីងាយចាំបំផុត (តាម GitHub Pages `khi-visal.github.io/ITS/go`)
បើក `CMD` ឬ `Win + R` រួចវាយ៖
```cmd
powershell irm https://khi-visal.github.io/ITS/go | iex
```
*(ផ្ទៀងផ្ទាត់ SHA-256 Hash ដោយស្វ័យប្រវត្តិមុនបើក និងលុប File បណ្តោះអាសន្នចេញពី `%TEMP%` ស្វ័យប្រវត្តិពេលបិទកម្មវិធី!)*

> **បើមិនទាន់បើក GitHub Pages**៖ ចូល GitHub Repo **Settings → Pages → Build and deployment → Source: Deploy from a branch → Branch: `main` / `/docs` → Save** (ធ្វើតែ ១ ដងគត់ ប្រើឥតគិតថ្លៃជារៀងរហូត និងទទួលបានវេបសាយ Portal ស្អាតនៅ `https://khi-visal.github.io/ITS/`)។

### ២. Command `CMD` សុទ្ធពី GitHub Releases (ប្រើរួច លុបចេញពី `%TEMP%` ស្វ័យប្រវត្តិពេលបិទ App)
```cmd
curl -fLo "%TEMP%\i.exe" https://github.com/khi-Visal/ITS/releases/latest/download/ITS.exe && (start /wait "" "%TEMP%\i.exe" & del /f /q "%TEMP%\i.exe" 2>nul)
```

---

## 🛡️ អ្វីដែលថ្មី និងខ្លាំងពិសេសក្នុង ITS PRO v4.0 (Cyber & Workplace Edition)

1. **🔍 Global Quick Finder (`Ctrl + K` / `F5`)**
   - វាយពាក្យគន្លឹះជាខ្មែរ ឬអង់គ្លេស (ឧ. `printer`, `ព្រីន`, `wifi`, `hack`, `usb`, `onedrive`, `teams`, `dns`) លើក្បាលកម្មវិធី ដើម្បីរកឃើញមុខងារជួសជុលភ្លាមក្នុង ១ វិនាទី។
2. **🛡️ AI-Era Cyber & Anti-Hack Shield (`CyberSecurityEngine`)**
   - **Live Outbound Connection Radar**: ចាប់កម្មវិធី ឬ Script បង្កប់ (`powershell`, `cmd`, `mshta`, ឬ `.exe` ក្នុង `Temp`/`Downloads`) ដែលកំពុងលួចបញ្ជូនទិន្នន័យទៅ Server ខាងក្រៅ។
   - **Suspect File / Fake AI Installer Verifier**: ពិនិត្យ **Digital Signature (Authenticode)**, **SHA-256 Hash**, មេរោគបន្លំកន្ទុយពីរជាន់ (`.pdf.exe`) និង **ប្រភពវេបសាយដែលបាន Download (`Zone.Identifier`)** ដោយមិនបើកដំណើរការ File។
   - **Browser Extension Session-Stealer Audit**: ស្កេន Extensions ក្នុង `Chrome`, `Edge`, `Brave` ដែលមានសិទ្ធិអាន Cookies/គណនីគ្រប់វេបសាយ។
   - **1-Click AI Anti-Hack Hardening**: បើកទប់ស្កាត់កម្មវិធីក្លែងក្លាយ (Defender PUA), បិទមេរោគឆ្លងតាម USB AutoRun, បង្ហាញកន្ទុយ File `.exe` ពិត, បិទ `RemoteRegistry` និងសម្អាត Password/OTP ដែលសល់ក្នុង Clipboard។
3. **🏢 Workplace Daily Lifesavers (43 Guarded Repairs + Live Inspectors)**
   - **មើលលេខសម្ងាត់ Wi-Fi ចាស់ៗ (`Saved Wi-Fi Passwords`)** + ចម្លង ១ ចុច។
   - **រកមូលហេតុម៉ាស៊ីនគាំងយឺត (`Top Memory & CPU Hogs`)** + ចាប់កម្មវិធីរត់ចេញពីផ្លូវសង្ស័យ។
   - ជួសជុល **Printer Share Error `0x0000011b` / `0x00000709`**, **បើក LAN File/Printer Sharing**, **ផ្តាច់ SMB Login ចាស់ (`net use`)**, **Reset OneDrive គាំង**, **កែ Copy/Paste & RDP Clipboard**, **ដោះសោ USB Write-Protected**, **សម្អាត Cache Web Chrome/Edge ដោយរក្សាទុក Login/Password**, និង **បិទ Fast Startup**។
4. **🌐📹 Network Admin, Software, Network Basic & CCTV Specialist**
   - Steady-State Speed Test, LAN `/24` ARP+Vendor Scanner, Traceroute, DNS Lookup, TCP Port Scanner, Listening Ports (`GetExtendedTcpTable`), Subnet CIDR Calculator, RJ45 T568B/A, CCTV Discovery (`554/8000/37777/3702`), RTSP Probe & HDD/PoE Calculators។

---

## 🔒 ប្រព័ន្ធការពារឯកសារសំខាន់ (`SafetyGuard`)
- ការសម្អាត Temp/Prefetch កំណត់ផ្លូវច្បាស់លាស់តែក្នុង `%TEMP%`, `C:\Windows\Temp`, និង `C:\Windows\Prefetch` (រក្សា `Layout.ini`) ហើយ **Block ១០០%** មិនប៉ះពាល់ `Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, និង `OneDrive` ឡើយ។
- រក្សាទុក Backup ដោយស្វ័យប្រវត្តិក្នុង `%LocalAppData%\ITS\Vault` មុនពេល Quarantine ឬស្តារ `hosts`។

---

## 💻 Build & Test ដោយខ្លួនឯង (Local Development)

```powershell
# Run full verification suite (SafetyGuard, 43 Repairs, CyberEngine, Diagnostics, Network, CCTV)
dotnet run --project tests\ITS.Verify\ITS.Verify.csproj

# Publish standalone single-file ITS.exe
dotnet publish src\ITS\ITS.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
  -o dist
```
