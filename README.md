# ITS PRO v5.3 — 2026-2027 Real-Time Live Telemetry, Smart Guided IT Support, App Updater & Cyber Anti-Hack Suite

<p align="left">
  <img src="src/ITS/Assets/its_256.png" width="84" alt="ITS Logo"/>
</p>

**ITS PRO v5.3 (`ITS.exe` & `ITS_Setup.exe`)** គឺជាឈុតកម្មវិធីជំនួយការ IT Support ឆ្លាតវៃជំនាន់ថ្មី **2026–2027** & Cyber Anti-Hack គ្រប់ជំនាញសម្រាប់ការងារប្រចាំថ្ងៃ មាន **ប្រព័ន្ធ Real-Time Live Telemetry 1.5s (CPU %, RAM, ទីតាំង `.exe` ពិត, ចរាចរណ៍ Network RX/TX ផ្ទាល់, ទំហំ Drive ផ្ទាល់)**, **Smart Guide ពន្យល់ពីបញ្ហា & មុខងារគ្រប់ប៊ូតុង**, **មជ្ឈមណ្ឌល Update កម្មវិធីចាស់ៗ (Update ម្តងមួយ ឬ Update All)**, **ប៊ូតុង Delete All Browser Extensions**, ប្រព័ន្ធ **Live Auto-Sync & Self-Healing UI**, ប៊ូតុងប្តូរផ្ទៃ **ស / ខ្មៅ (Light & Dark Mode)**, ប៊ូតុងរូបភាពប្តូរភាសា **ខ្មែរ ⇄ English**, អាចអូស **Mouse Select & Copy** ទូទាំងកម្មវិធី, និងប្រព័ន្ធការពារឯកសារសំខាន់ **Zero-Data-Loss (`SafetyGuard`)**។

📩 **ទំនាក់ទំនង Telegram ផ្ទាល់**: [https://t.me/KHIVISAL](https://t.me/KHIVISAL) (`@KHIVISAL`)

---

## 💿 ទាញយក Setup Installer ឬដំណើរការលើម៉ាស៊ីនអតិថិជនតាម Command ខ្លី

### ០. ឯកសារដំឡើងពេញលេញ (`ITS_Setup.exe` — សម្រាប់ផ្ញើឱ្យគេដំឡើងលើម៉ាស៊ីន)
- **ទាញយកផ្ទាល់**: [https://github.com/khi-Visal/ITS/releases/latest/download/ITS_Setup.exe](https://github.com/khi-Visal/ITS/releases/latest/download/ITS_Setup.exe)
- មានផ្ទាំង Setup Wizard ទំនើប (**ខ្មែរ / English** + **ផ្ទៃ ស / ខ្មៅ**), បង្កើត Shortcut លើ **Desktop** និង **Start Menu**, ភ្ជាប់សៀវភៅណែនាំ PDF និងអាច **Uninstall** ចេញពី `Windows Settings -> Installed Apps` ដោយស្អាត ១០០% (ឬដំឡើងស្ងាត់តាម `ITS_Setup.exe /S`)។

### ១. Command បើកប្រើភ្លាមៗមិនបញ្ចូលក្នុងម៉ាស៊ីន (លុបចេញពី `%TEMP%` ស្វ័យប្រវត្តិពេលបិទ App)
បើក `CMD` ឬ `Win + R` រួចវាយ៖
```cmd
powershell -NoP -W Hidden -c "irm https://raw.githubusercontent.com/khi-Visal/ITS/main/docs/go|iex"
```
*(ផ្ទៀងផ្ទាត់ SHA-256 Hash ដោយស្វ័យប្រវត្តិមុនបើក និងលុប File បណ្តោះអាសន្នចេញពី `%TEMP%` ស្វ័យប្រវត្តិពេលបិទកម្មវិធី!)*

### ២. Command ទាញយកដំឡើងជា App ជាប់លើម៉ាស៊ីន (បង្កើត Shortcut លើ Desktop & Start Menu)
```cmd
powershell -NoP -c "irm https://raw.githubusercontent.com/khi-Visal/ITS/main/docs/install|iex"
```

### ៣. Command `CMD` សុទ្ធពី GitHub Releases (ប្រើរួច លុបចេញពី `%TEMP%` ស្វ័យប្រវត្តិពេលបិទ App)
```cmd
curl -fLo "%TEMP%\i.exe" https://github.com/khi-Visal/ITS/releases/latest/download/ITS.exe && (start /wait "" "%TEMP%\i.exe" & del /f /q "%TEMP%\i.exe" 2>nul)
```

---

## 🛡️ អ្វីដែលថ្មី និងខ្លាំងពិសេសក្នុង ITS PRO v5.3 (Real-Time Live Telemetry & Full-App Polish Edition)

1. **☀️🌙 1-Click Light / Dark Mode + រូបប្តូរភាសា + អូស Mouse Select & Copy គ្រប់កន្លែង**
   - ប្តូរផ្ទៃ **ស (Light Mode)** និង **ខ្មៅ (Dark Mode)** ឬប្តូរភាសា **ខ្មែរ / English** ដោយគ្រាន់តែចុចលើរូបតំណាង (Icon) ១ ដង និងអាចអូស Mouse Copy Serial, IP, MAC, Port, Error ឬលទ្ធផលគណនាគ្រប់ផ្ទាំង។
2. **🎯 2026–2027 Smart Symptom Root-Cause Triage & 1-Click Official Winget Deployer**
   - វិភាគរោគសញ្ញារហ័ស ៦ ករណី (ម៉ាស៊ីនយឺត, អត់ដើរ Net/Wi-Fi, Printer/Share Error, សង្ស័យគេ Hack, សំឡេង/Camera, BSOD) និងដំឡើងកម្មវិធីផ្លូវការ ១-ចុច តាម Microsoft Winget (`VC++ Redist AIO`, `Chrome`, `Firefox`, `7-Zip`, `VLC`, `Telegram`, `AnyDesk`, `Acrobat`, `Notepad++`, `Zoom`)។
3. **🛡️ AI-Era Cyber & Anti-Hack Shield (`CyberSecurityEngine` + Direct Locate)**
   - **Browser Extension Session-Stealer Audit**: ស្កេនគ្រប់ Profile (`Chrome`, `Edge`, `Brave`, `Opera`, `Vivaldi`) បង្ហាញ Profile + ID + ប៊ូតុង **បើកក្នុង Browser ផ្ទាល់** និង **បើកថតឯកសារលើម៉ាស៊ីន**។
   - **Live Outbound Connection Radar + Panic Network Cut-Off**: បើកទីតាំង `.exe` ផ្ទាល់, ស្កេន Digital Signature/SHA-256/Download URL, និងប៊ូតុង **បន្ទាន់៖ ផ្តាច់ Network ភ្លាម** ពេលមានគេកំពុង Hack។
4. **🏢 52 Guarded IT Repairs + Direct Process / Port / Printer Controls**
   - បន្ថែមការជួសជុល `VCRUNTIME140.dll`, Camera & Mic, WinHTTP Proxy, Windows Credential Manager, Blank Defender UI, Frozen Start/Taskbar, Missing Wi-Fi Icon (`WlanSvc`) ព្រមទាំងប៊ូតុងបើកទីតាំង ឬបិទកម្មវិធីស៊ី RAM ខ្ពស់។
5. **📹🌐 Pro 4-Calculator CCTV Engineering & Network Suite**
   - **៤ ម៉ាស៊ីនគណនា CCTV កម្រិតវិស្វករ**៖ (១) Storage + ទំហំពិតក្នុង NVR (`TiB`) + `RAID 0/1/5/6/10`, (២) `PoE / Hi-PoE PTZ 60W` + Gigabit Uplink, (៣) **លេខ Lens (`2.8mm–16mm`), មុំមើល (`HFoV°`) & ចម្ងាយចាប់មុខ/ស្លាកលេខស្តង់ដារ `DORI PPM`**, និង (៤) **ដុំភ្លើងរួម `12V (Amps)`, ការធ្លាក់ភ្លើងខ្សែពេលយប់ (`IR Voltage Drop`) & រយៈពេលកាន់ភ្លើង `UPS (VA)`**។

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
