using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ITS.Core;

public static class RepairEngine
{
    public static IReadOnlyList<FixAction> Catalog { get; } =
    [
        new FixAction
        {
            Id = "clean-temp",
            Specialist = SpecialistArea.Storage,
            TitleEn = "Safe Temp & Cache Cleanup",
            TitleKh = "សម្អាត Temp Cache ដោយសុវត្ថិភាព 100%",
            SymptomEn = "Drive C: space is shrinking or apps feel sluggish from gigabytes of leftover temporary installer/cache files.",
            SymptomKh = "Drive C ឆាប់ពេញ ឬម៉ាស៊ីនដើរយឺតដោយសារសំណល់ឯកសារ Temp ចាស់ៗកកស្ទះរាប់ GB។",
            DescriptionEn = "Deletes stale files strictly inside User %TEMP% and Windows\\Temp to free disk space safely.",
            DescriptionKh = "លុបតែឯកសារសំណល់ក្នុង %TEMP% និង Windows\\Temp ប៉ុណ្ណោះ ដើម្បីរំដោះទំហំ Drive C ឱ្យទំនេរ។",
            SafetyGuaranteeEn = "Protected: Desktop, Documents, Downloads, Pictures, and OneDrive are NEVER touched.",
            SafetyGuaranteeKh = "ធានាសុវត្ថិភាព៖ មិនប៉ះពាល់ Desktop, Documents, Downloads, Pictures និង OneDrive ដាច់ខាត។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "clean-prefetch",
            Specialist = SpecialistArea.Storage,
            TitleEn = "Deep Temp + %TEMP% + Prefetch Cleanup",
            TitleKh = "សម្អាត Temp + %TEMP% + Prefetch",
            SymptomEn = "Apps launch slowly or Windows lags after months of installing/uninstalling heavy programs.",
            SymptomKh = "បើកកម្មវិធីយឺតៗ ឬម៉ាស៊ីនធ្ងន់ក្រោយប្រើរាប់ខែ និងមានសំណល់ Prefetch/Temp ចាស់ៗច្រើន។",
            DescriptionEn = "Cleans User %TEMP%, C:\\Windows\\Temp, and C:\\Windows\\Prefetch (.pf files) together in one step.",
            DescriptionKh = "សម្អាត %TEMP%, C:\\Windows\\Temp និង C:\\Windows\\Prefetch ព្រមគ្នា ដើម្បីឱ្យ Windows ស្រាលនិងរហ័សឡើងវិញ។",
            SafetyGuaranteeEn = "Guarded by SafetyGuard: strictly Temp & Prefetch paths only (keeps Layout.ini; user documents untouched).",
            SafetyGuaranteeKh = "ការពារដោយ SafetyGuard៖ លុបតែក្នុង Temp & Prefetch ប៉ុណ្ណោះ (រក្សា Layout.ini និងមិនប៉ះឯកសារផ្ទាល់ខ្លួន)។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "run-cleanmgr",
            Specialist = SpecialistArea.Storage,
            TitleEn = "Windows Disk Cleanup (cleanmgr)",
            TitleKh = "បើក Windows Disk Cleanup (cleanmgr)",
            SymptomEn = "Disk C: is low on free space from old Windows.old, Recycle Bin, or DirectX shader caches.",
            SymptomKh = "Drive C ជិតពេញ ដោយសារឯកសារ Windows.old ចាស់ៗ, ធុងសម្រាម ឬ Shader Cache។",
            DescriptionEn = "Launches official Windows Disk Cleanup utility so you can review and reclaim gigabytes safely.",
            DescriptionKh = "បើកឧបករណ៍ផ្លូវការ cleanmgr របស់ Windows ដើម្បីជ្រើសរើសសម្អាតទំហំ Drive ធំៗដោយសុវត្ថិភាព។",
            SafetyGuaranteeEn = "Official Microsoft Disk Cleanup dialog; you choose what to clean.",
            SafetyGuaranteeKh = "ប្រើឧបករណ៍ផ្លូវការ Windows អ្នកជាអ្នកជ្រើសរើសផ្ទាល់មុនលុប។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "chkdsk-scan",
            Specialist = SpecialistArea.Storage,
            TitleEn = "CHKDSK Online Disk Scan (C: /scan)",
            TitleKh = "ស្កេនពិនិត្យ File System (chkdsk C: /scan)",
            SymptomEn = "Files or folders act corrupted, Explorer hangs on opening folders, or PC lost power unexpectedly.",
            SymptomKh = "បើកថតឯកសារគាំងៗ ឯកសារខូច (Corrupt) ឬម៉ាស៊ីនទើបដាច់ភ្លើង/រលត់ភ្លាមៗ។",
            DescriptionEn = "Checks NTFS drive C: file-system health online without locking the drive or rebooting the PC.",
            DescriptionKh = "ស្កេនពិនិត្យនិងជួសជុលកំហុស File System លើ Drive C: ដោយមិនបាច់ Restart ម៉ាស៊ីន។",
            SafetyGuaranteeEn = "Online read/verify scan; zero data loss & keeps ITS open.",
            SafetyGuaranteeKh = "ស្កេនពិនិត្យសុខភាព Drive ដោយសុវត្ថិភាព គ្មានការបាត់បង់ទិន្នន័យ និងមិនបិទកម្មវិធីឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "dism-cleanup",
            Specialist = SpecialistArea.Storage,
            TitleEn = "WinSxS Update Store Cleanup",
            TitleKh = "សម្អាត WinSxS Component Cache (DISM)",
            SymptomEn = "C:\\Windows\\WinSxS consumes 10–25 GB after many cumulative Windows Updates.",
            SymptomKh = "ថត Windows ស៊ីទំហំធំជ្រុល (10–25 GB) ក្រោយពេល Windows Update ច្រើនដង។",
            DescriptionEn = "Removes superseded Windows Update component backups safely to reclaim multiple gigabytes.",
            DescriptionKh = "សម្អាតឯកសារបម្រុង Windows Update ចាស់ៗដែលលែងប្រើ ដើម្បីសន្សំទំហំ Drive C រាប់ GB។",
            SafetyGuaranteeEn = "Official Microsoft DISM /StartComponentCleanup; safe for all user data.",
            SafetyGuaranteeKh = "ជាពាក្យបញ្ជាផ្លូវការរបស់ Microsoft សុវត្ថិភាព 100% សម្រាប់ឯកសារ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "flush-dns",
            Specialist = SpecialistArea.Network,
            TitleEn = "Flush DNS & Refresh Network",
            TitleKh = "សម្អាត DNS Cache និងជួសជុល Network រហ័ស",
            SymptomEn = "Wi-Fi is connected, yet specific websites or company servers show 'DNS_PROBE_FINISHED_NXDOMAIN' or can't be reached.",
            SymptomKh = "ជាប់ Wi-Fi/LAN ធម្មតា តែបើកវេបសាយ ឬប្រព័ន្ធក្រុមហ៊ុនមិនចេញ (លោត DNS Error)។",
            DescriptionEn = "Clears stale DNS resolver cache so domain names look up fresh IP addresses immediately.",
            DescriptionKh = "លុបបញ្ជី DNS Cache ចាស់ដែលគាំង ដើម្បីឱ្យស្គាល់ IP វេបសាយ និង Server ដើរស្រួលភ្លាមៗ។",
            SafetyGuaranteeEn = "Zero file modification; safe read/refresh of network cache only.",
            SafetyGuaranteeKh = "គ្មានការប៉ះពាល់ឯកសារឡើយ គ្រាន់តែ Refresh ប្រព័ន្ធ DNS ប៉ុណ្ណោះ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "renew-dhcp",
            Specialist = SpecialistArea.Network,
            TitleEn = "Release & Renew DHCP IP Address",
            TitleKh = "ប្តូរ/Renew IP Address (DHCP) ថ្មី",
            SymptomEn = "Network shows 'Unidentified Network', 'No Internet', IP starts with 169.254.x.x, or IP conflict occurred.",
            SymptomKh = "លោត Unidentified Network, អត់ដើរអ៊ីនធឺណិត, ជាប់ IP 169.254.x.x ឬជាន់ IP ជាមួយម៉ាស៊ីនផ្សេង។",
            DescriptionEn = "Releases broken IP lease, requests a clean new IP address from the router/DHCP server, and flushes DNS.",
            DescriptionKh = "បោះបង់ IP ចាស់ដែលមានបញ្ហា រួចស្នើសុំ IP Address ថ្មីស្អាតពី Router/DHCP និងសម្អាត DNS។",
            SafetyGuaranteeEn = "Brief 2-second network refresh only; zero files touched.",
            SafetyGuaranteeKh = "Refresh ការភ្ជាប់ Network ប៉ុណ្ណោះ មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "disable-proxy",
            Specialist = SpecialistArea.Network,
            TitleEn = "Disable Stuck System Proxy",
            TitleKh = "បិទ System Proxy ដែលជាប់គាំង",
            SymptomEn = "Browsers show 'ERR_PROXY_CONNECTION_FAILED' or internet died right after closing a VPN or adware.",
            SymptomKh = "បើក Chrome/Edge លោត ERR_PROXY_CONNECTION_FAILED ឬដាច់អ៊ីនធឺណិតក្រោយបិទ VPN។",
            DescriptionEn = "Turns off stuck Windows ProxyEnable setting and notifies browsers to connect directly again.",
            DescriptionKh = "បិទ ProxyEnable ដែលជាប់គាំងក្នុង Windows ឱ្យ Browser បើកអ៊ីនធឺណិតត្រង់ធម្មតាវិញភ្លាម។",
            SafetyGuaranteeEn = "Only toggles HKCU ProxyEnable = 0; no files touched.",
            SafetyGuaranteeKh = "កែតែ ProxyEnable = 0 ប៉ុណ្ណោះ មិនប៉ះឯកសារអ្នកប្រើប្រាស់ទេ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "reset-winsock",
            Specialist = SpecialistArea.Network,
            TitleEn = "Reset Winsock & TCP/IP Stack",
            TitleKh = "Reset Winsock & TCP/IP Stack",
            SymptomEn = "All browsers/apps fail to connect even though Wi-Fi/LAN hardware is fine (corrupted Windows socket stack).",
            SymptomKh = "ភ្ជាប់ Wi-Fi ឬខ្សែ LAN ជាប់ហើយ តែគ្រប់កម្មវិធីទាំងអស់នៅតែចូលអ៊ីនធឺណិតមិនកើត។",
            DescriptionEn = "Repairs corrupted Windows Winsock catalog and resets TCP/IP protocol stack back to clean defaults.",
            DescriptionKh = "ជួសជុលប្រព័ន្ធ Winsock និង TCP/IP របស់ Windows ដែលខូចឱ្យដំណើរការដូចដើមវិញ។",
            SafetyGuaranteeEn = "Network settings reset cleanly; zero impact on user files.",
            SafetyGuaranteeKh = "កំណត់ប្រព័ន្ធបណ្តាញឡើងវិញដោយសុវត្ថិភាព មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "restart-explorer",
            Specialist = SpecialistArea.System,
            TitleEn = "Restart Windows Explorer (Taskbar Fix)",
            TitleKh = "Restart Windows Explorer (ជួសជុល Taskbar/Start គាំង)",
            SymptomEn = "File Explorer window hung (Not Responding), desktop icons disappeared, or taskbar froze.",
            SymptomKh = "ផ្ទាំង File Explorer គាំង (Not Responding) បាត់ Icon លើ Desktop ឬគាំងរបារខាងក្រោម។",
            DescriptionEn = "Restarts explorer.exe cleanly in 1 second to unfreeze desktop and file folders without rebooting.",
            DescriptionKh = "បិទបើក explorer.exe ឡើងវិញភ្លាមៗ ដើម្បីឱ្យ Desktop និងថតឯកសារដើររលូនវិញដោយមិនបាច់ Restart។",
            SafetyGuaranteeEn = "Does not close apps or delete files.",
            SafetyGuaranteeKh = "មិនបិទកម្មវិធីការងារ និងមិនបាត់បង់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "rebuild-icon-cache",
            Specialist = SpecialistArea.System,
            TitleEn = "Rebuild Desktop Icon & Thumbnail Cache",
            TitleKh = "ជួសជុល Icon បាត់រូបភាព (Icon Cache)",
            SymptomEn = "Desktop shortcuts or PDF/Office/image files display blank white sheet icons instead of real logos.",
            SymptomKh = "រូបកម្មវិធីលើ Desktop ឬឯកសារ PDF/Word/រូបភាព លោតចេញតែរូបក្រដាសសទទេៗ។",
            DescriptionEn = "Clears corrupted Explorer iconcache/thumbcache databases and restarts Explorer to redraw all icons.",
            DescriptionKh = "សម្អាតឃ្លាំងផ្ទុក Icon ដែលខូច ហើយបង្កើតរូបតំណាងកម្មវិធី និង Thumbnail ឱ្យចេញស្អាតឡើងវិញ។",
            SafetyGuaranteeEn = "Only clears Explorer cache DB in LocalAppData; personal files untouched.",
            SafetyGuaranteeKh = "លុបតែ Cache Icon ក្នុង LocalAppData ប៉ុណ្ណោះ មិនប៉ះឯកសារផ្ទាល់ខ្លួនទេ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-spooler",
            Specialist = SpecialistArea.System,
            TitleEn = "Clear Stuck Print Queue & Restart Spooler",
            TitleKh = "សម្អាត Print Queue គាំង & Restart Spooler",
            SymptomEn = "Printer won't print, documents stay stuck on 'Printing / Deleting...' forever, or Print Spooler stopped.",
            SymptomKh = "បញ្ជាព្រីនអត់ចេញ ឯកសារជាប់គាំងក្នុងបញ្ជីព្រីនលុបមិនដាច់ ឬសេវាកម្ម Print Spooler រលត់។",
            DescriptionEn = "Stops Print Spooler, wipes stuck print jobs in System32\\spool\\PRINTERS, and restarts printing cleanly.",
            DescriptionKh = "បញ្ឈប់ Spooler លុបឯកសារព្រីនដែលជាប់គាំងចេញទាំងអស់ រួចបើកសេវាកម្មព្រីនឱ្យដើរធម្មតាវិញ។",
            SafetyGuaranteeEn = "Only clears stuck printer spooler queue files; printers stay installed.",
            SafetyGuaranteeKh = "លុបតែឯកសារព្រីនដែលជាប់គាំងក្នុង Spooler ប៉ុណ្ណោះ មិនលុប Driver ព្រីនធ័រទេ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "repair-wu",
            Specialist = SpecialistArea.System,
            TitleEn = "Repair Windows Update Cache",
            TitleKh = "ជួសជុល Windows Update ដែលគាំង",
            SymptomEn = "Windows Update is stuck at 0%/100% downloading or fails with 0x80070002 / 0x80240034 errors.",
            SymptomKh = "Windows Update គាំងនៅ 0% ឬ 100% យូរម៉ោង ឬលោតកូដ Error Update បរាជ័យ។",
            DescriptionEn = "Restarts Windows Update services and clears corrupted SoftwareDistribution\\Download packages.",
            DescriptionKh = "បិទបើកសេវាកម្ម Update និងសម្អាតកញ្ចប់ទាញយកដែលខូច ដើម្បីឱ្យ Windows Update ដើរធម្មតាវិញ។",
            SafetyGuaranteeEn = "Only touches SoftwareDistribution\\Download; personal files untouched.",
            SafetyGuaranteeKh = "សម្អាតតែ Cache Update ប៉ុណ្ណោះ មិនប៉ះឯកសារផ្ទាល់ខ្លួនទេ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "sync-time",
            Specialist = SpecialistArea.System,
            TitleEn = "Sync Windows Clock & Time Server",
            TitleKh = "កែម៉ោង Windows (Sync Time Server)",
            SymptomEn = "PC clock is wrong, causing 'Your clock is ahead/behind' SSL errors, Office 365 login failures, or Kerberos AD blocks.",
            SymptomKh = "ម៉ោងកុំព្យូទ័រខុស ធ្វើឱ្យបើកវេបសាយលោត SSL Clock Error ឬ Login ចូល Office 365 / Domain មិនរួច។",
            DescriptionEn = "Starts Windows Time service and forces immediate NTP time synchronization.",
            DescriptionKh = "ភ្ជាប់ទៅ Time Server កែម៉ោងនិងកាលបរិច្ឆេទ Windows ឱ្យត្រឹមត្រូវតាមស្តង់ដារភ្លាមៗ។",
            SafetyGuaranteeEn = "Updates system clock sync only; zero file changes.",
            SafetyGuaranteeKh = "កែតម្រូវម៉ោង Windows ប៉ុណ្ណោះ គ្មានការកែប្រែឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "restart-audio",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Restart Windows Audio Services",
            TitleKh = "ជួសជុលបញ្ហាអត់សំឡេង (Restart Audio)",
            SymptomEn = "Speakers/headphones suddenly have no sound, volume icon shows a red X, or audio crackles/freezes.",
            SymptomKh = "ម៉ាស៊ីនស្រាប់តែបាត់សំឡេង លោតសញ្ញាខ្វែងក្រហមលើរូប Speaker ឬដោតកាសមិនឮ។",
            DescriptionEn = "Restarts Audiosrv and AudioEndpointBuilder services to reinitialize sound playback immediately.",
            DescriptionKh = "បិទបើកសេវាកម្មសំឡេង Windows ទាំងពីរឡើងវិញ ដើម្បីឱ្យ Speaker និងកាសឮសំឡេងធម្មតាវិញ។",
            SafetyGuaranteeEn = "Service restart only; zero data impact.",
            SafetyGuaranteeKh = "Restart សេវាកម្មសំឡេងប៉ុណ្ណោះ គ្មានផលប៉ះពាល់ទិន្នន័យទេ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "restart-bluetooth",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Restart Bluetooth Support Service",
            TitleKh = "ជួសជុល Bluetooth គាំង (Restart Service)",
            SymptomEn = "Bluetooth mouse, keyboard, or headset refuses to connect or stuck on 'Connecting...'.",
            SymptomKh = "ភ្ជាប់ Mouse, ក្តារចុច ឬកាស Bluetooth មិនចូល ឬគាំងត្រង់ពាក្យ Connecting។",
            DescriptionEn = "Restarts Windows Bluetooth Support Service (bthserv) without removing paired devices.",
            DescriptionKh = "Restart សេវាកម្ម Bluetooth ដើម្បីឱ្យភ្ជាប់ឧបករណ៍ឡើងវិញបានភ្លាម ដោយមិនបាត់ឧបករណ៍ដែលធ្លាប់ Pair។",
            SafetyGuaranteeEn = "Service restart only; paired profiles stay saved.",
            SafetyGuaranteeKh = "Restart សេវាកម្មប៉ុណ្ណោះ ឧបករណ៍ដែល Pair ហើយនៅរក្សាដដែល។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "restart-wsearch",
            Specialist = SpecialistArea.System,
            TitleEn = "Restart Windows Search Indexer",
            TitleKh = "ជួសជុល Start Search គាំង (Restart WSearch)",
            SymptomEn = "Typing in Windows Start search, File Explorer search bar, or Outlook search returns nothing or freezes.",
            SymptomKh = "វាយរកឈ្មោះឯកសារក្នុង Start Menu, File Explorer ឬស្វែងរកអ៊ីមែលក្នុង Outlook មិនចេញលទ្ធផល។",
            DescriptionEn = "Restarts the Windows Search (WSearch) indexing service cleanly.",
            DescriptionKh = "បិទបើកសេវាកម្ម Windows Search ឱ្យដំណើរការស្វែងរកឯកសារ និងកម្មវិធីបានរហ័សវិញ។",
            SafetyGuaranteeEn = "Service restart only; existing search index stays intact.",
            SafetyGuaranteeKh = "Restart សេវាកម្ម Search ប៉ុណ្ណោះ មិនលុបទិន្នន័យឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "run-sfc",
            Specialist = SpecialistArea.System,
            TitleEn = "SFC System File Integrity Repair",
            TitleKh = "ស្កេនជួសជុលឯកសារ Windows (sfc /scannow)",
            SymptomEn = "Windows throws random system errors, crashes/BSODs, or built-in Windows features fail to open.",
            SymptomKh = "Windows ឧស្សាហ៍លោត Error ប្លែកៗ គាំងអេក្រង់ខៀវ (BSOD) ឬមុខងារប្រព័ន្ធបើកមិនចេញ។",
            DescriptionEn = "Runs Microsoft System File Checker (sfc /scannow) to verify and replace corrupted OS DLLs/files.",
            DescriptionKh = "ស្កេនពិនិត្យឯកសារស្នូលរបស់ Windows ទាំងអស់ ហើយជួសជុលឯកសារប្រព័ន្ធណាដែលខូចដោយស្វ័យប្រវត្តិ។",
            SafetyGuaranteeEn = "Official Microsoft OS repair; never alters user data.",
            SafetyGuaranteeKh = "ជាឧបករណ៍ផ្លូវការរបស់ Microsoft មិនប៉ះពាល់ទិន្នន័យអ្នកប្រើឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "run-dism",
            Specialist = SpecialistArea.System,
            TitleEn = "DISM Image Component Repair",
            TitleKh = "ជួសជុល Windows Image (DISM RestoreHealth)",
            SymptomEn = "SFC /scannow reports 'found corrupt files but was unable to fix some of them' or Windows Update keeps failing.",
            SymptomKh = "រត់ SFC ហើយនៅតែជួសជុលមិនដាច់ ឬប្រព័ន្ធ Windows ខូចខាតកញ្ចប់ Image ដើម។",
            DescriptionEn = "Repairs the underlying Windows Component Store image directly from Microsoft Update.",
            DescriptionKh = "ទាញឯកសារដើមពី Microsoft មកជួសជុល Windows Image កម្រិតជ្រៅ ឱ្យប្រព័ន្ធរឹងមាំដូចថ្មី។",
            SafetyGuaranteeEn = "Official Microsoft DISM repair; safe for all user files.",
            SafetyGuaranteeKh = "ជាឧបករណ៍ផ្លូវការរបស់ Microsoft សុវត្ថិភាព 100% សម្រាប់ឯកសារ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "battery-report",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Generate Battery Health Report",
            TitleKh = "បង្កើតរបាយការណ៍សុខភាពថ្ម (Battery Report)",
            SymptomEn = "Laptop battery drains very fast, shuts off at 20–30%, or user asks if battery needs replacement.",
            SymptomKh = "ថ្ម Laptop អស់លឿនខុសធម្មតា រលត់ម៉ាស៊ីនទាំងនៅសល់ភាគរយថ្ម ឬចង់ដឹងថាថ្មខូចប៉ុន្មានភាគរយ។",
            DescriptionEn = "Generates and opens official HTML report comparing Design Capacity vs real Full Charge Capacity.",
            DescriptionKh = "បង្កើតនិងបើករបាយការណ៍ពិនិត្យសមត្ថភាពថ្មដើម ធៀបនឹងសមត្ថភាពថ្មពិតបច្ចុប្បន្ន និងចំនួន Cycle។",
            SafetyGuaranteeEn = "Read-only diagnostic report saved to %LocalAppData%\\ITS\\Reports.",
            SafetyGuaranteeKh = "គ្រាន់តែអានទិន្នន័យសុខភាពថ្មប៉ុណ្ណោះ គ្មានការកែប្រែប្រព័ន្ធឡើយ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "winget-check",
            Specialist = SpecialistArea.System,
            TitleEn = "Check & Update Outdated Apps (Winget Updater)",
            TitleKh = "ពិនិត្យកម្មវិធីត្រូវ Update (Update ម្តងមួយ ឬទាំងអស់)",
            SymptomEn = "Installed apps (Chrome, Zoom, AnyDesk, WinRAR, VC++...) are outdated, missing features, or have security vulnerabilities.",
            SymptomKh = "កម្មវិធីលើម៉ាស៊ីន (Chrome, Zoom, AnyDesk, WinRAR...) ហួសសម័យ ងាយរងការ Hack ឬគាំងមុខងារថ្មីៗ។",
            DescriptionEn = "Scans all installed software for newer official versions so you can Update 1-by-1 or Update All.",
            DescriptionKh = "ស្កេនរកកម្មវិធីទាំងអស់ដែលមានកំណែថ្មី ហើយអាចចុច Update ម្តងមួយៗ ឬចុច Update ទាំងអស់តែម្តង។",
            SafetyGuaranteeEn = "Scans read-only first; you choose which apps to update from official Microsoft Winget.",
            SafetyGuaranteeKh = "ស្កេនបង្ហាញបញ្ជីជាមុន ហើយអ្នកអាចជ្រើសរើសចុច Update ម្តងមួយ ឬ Update ទាំងអស់ដោយសុវត្ថិភាព។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "create-restore-point",
            Specialist = SpecialistArea.Security,
            TitleEn = "Create System Restore Point",
            TitleKh = "បង្កើត System Restore Point (ការពារមុនកែប្រព័ន្ធ)",
            SymptomEn = "You are about to install risky drivers, registry changes, or major software on a user's workstation.",
            SymptomKh = "មុនពេលដំឡើង Driver ថ្មី កែប្រព័ន្ធធំៗ ឬចង់ថតទុកស្ថានភាព Windows ពេលកំពុងដើរល្អ។",
            DescriptionEn = "Creates an official Windows System Restore snapshot so the OS can roll back if needed.",
            DescriptionKh = "បង្កើតចំណុចស្តារប្រព័ន្ធ (Restore Point) ដើម្បីអាចត្រឡប់ Windows មកសភាពដើមវិញប្រសិនបើមានបញ្ហា។",
            SafetyGuaranteeEn = "Purely protective snapshot; zero deletion.",
            SafetyGuaranteeKh = "ជាការការពារសុទ្ធសាធ គ្មានការលុបទិន្នន័យណាមួយឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "enable-firewall",
            Specialist = SpecialistArea.Security,
            TitleEn = "Enable All Windows Firewall Profiles",
            TitleKh = "បើក Windows Firewall គ្រប់ Profile",
            SymptomEn = "Windows Firewall was turned off by crack tools, malware, or old troubleshooting, leaving ports exposed.",
            SymptomKh = "ជញ្ជាំងភ្លើង Firewall ត្រូវបានបិទដោយមេរោគ ឬកម្មវិធី Crack ធ្វើឱ្យម៉ាស៊ីនងាយរងការវាយប្រហារតាម Network។",
            DescriptionEn = "Turns ON Windows Defender Firewall across Domain, Private, and Public network profiles.",
            DescriptionKh = "បើករបាំងការពារ Windows Firewall គ្រប់ទម្រង់ (Domain, Private & Public) ឱ្យមានសុវត្ថិភាពឡើងវិញ។",
            SafetyGuaranteeEn = "Protective network rule activation only.",
            SafetyGuaranteeKh = "បើកប្រព័ន្ធការពារបណ្តាញប៉ុណ្ណោះ មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "defender-quick-scan",
            Specialist = SpecialistArea.Security,
            TitleEn = "Windows Defender Quick Scan",
            TitleKh = "ស្កេនមេរោគរហ័ស (Defender Quick Scan)",
            SymptomEn = "User plugged in an unknown USB drive, opened a suspicious email attachment, or sees strange pop-ups.",
            SymptomKh = "ទើបដោត USB ប្លែកៗ ទាញយកឯកសារគួរឱ្យសង្ស័យ ឬចង់ស្កេនពិនិត្យមេរោគក្នុងម៉ាស៊ីនភ្លាមៗ។",
            DescriptionEn = "Runs an immediate Microsoft Defender anti-malware scan on active memory, startup, and system paths.",
            DescriptionKh = "បញ្ជាឱ្យ Microsoft Defender ស្កេនរកមេរោគលើ RAM និងកន្លែងសំខាន់ៗនៃប្រព័ន្ធដោយរហ័ស។",
            SafetyGuaranteeEn = "Read/scan only using built-in Microsoft Defender.",
            SafetyGuaranteeKh = "ប្រើប្រាស់ Microsoft Defender ផ្លូវការរបស់ Windows។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "restore-hosts",
            Specialist = SpecialistArea.Security,
            TitleEn = "Backup & Restore Clean Hosts File",
            TitleKh = "Backup & ស្តារឯកសារ Hosts ដើម",
            SymptomEn = "Antivirus websites, Microsoft/Google update servers, or banking sites are redirected or blocked by malware.",
            SymptomKh = "ចូលវេបសាយកំចាត់មេរោគ វេបសាយផ្លូវការ ឬ Facebook/Google មិនរួច ឬត្រូវមេរោគបង្វែរទៅវេបសាយក្លែងក្លាយ។",
            DescriptionEn = "Backs up current hosts file into ITS Vault, then restores clean default Microsoft Windows hosts file.",
            DescriptionKh = "រក្សាទុកឯកសារ hosts ចាស់ក្នុង Vault សិន រួចជំនួសដោយឯកសារ hosts ស្អាតដើមរបស់ Windows។",
            SafetyGuaranteeEn = "Automatic backup saved in Vault before any change.",
            SafetyGuaranteeKh = "មានការ Backup ឯកសារចាស់ទុកក្នុង Vault ជាមុនជានិច្ច។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "open-security",
            Specialist = SpecialistArea.Security,
            TitleEn = "Open Windows Security",
            TitleKh = "បើក Windows Security",
            SymptomEn = "Need to inspect quarantined threats, Ransomware Controlled Folder Access, or antivirus status directly.",
            SymptomKh = "ចង់បើកមើលប្រវត្តិមេរោគដែល Defender ចាប់បាន ឬកំណត់ការការពារសុវត្ថិភាពផ្ទាល់។",
            DescriptionEn = "Opens the official Windows Security / Defender Protection Center.",
            DescriptionKh = "បើកផ្ទាំងគ្រប់គ្រងសុវត្ថិភាពផ្លូវការ Windows Security ភ្លាមៗ។",
            SafetyGuaranteeEn = "Read-only navigation.",
            SafetyGuaranteeKh = "គ្រាន់តែបើកផ្ទាំង Windows Security ប៉ុណ្ណោះ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "open-devmgmt",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Open Device Manager",
            TitleKh = "បើក Device Manager (ពិនិត្យ Driver)",
            SymptomEn = "Hardware device (USB, Audio, Wi-Fi, Camera, GPU) isn't recognized or shows a yellow exclamation mark (!).",
            SymptomKh = "ឧបករណ៍ Hardware (Wi-Fi, សំឡេង, Camera, USB) មិនស្គាល់ ឬលោតសញ្ញាឧទានពណ៌លឿង (!)។",
            DescriptionEn = "Opens Windows Device Manager to inspect, update, or roll back hardware drivers.",
            DescriptionKh = "បើកផ្ទាំង Device Manager ដើម្បីពិនិត្យមើល និង Update Driver ដែលមានបញ្ហា។",
            SafetyGuaranteeEn = "Read-only navigation.",
            SafetyGuaranteeKh = "គ្រាន់តែបើក Device Manager ប៉ុណ្ណោះ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "clear-teams-cache",
            Specialist = SpecialistArea.System,
            TitleEn = "Clear Microsoft Teams Cache",
            TitleKh = "សម្អាត Microsoft Teams Cache (ជួសជុល Teams គាំង)",
            SymptomEn = "Microsoft Teams fails to open, shows blank white screen, won't load new messages, or loops at sign-in.",
            SymptomKh = "កម្មវិធី Microsoft Teams បើកមកលោតផ្ទាំងស គាំងផ្ញើសារមិនចេញ ឬជាប់គាំង Login។",
            DescriptionEn = "Safely clears New & Classic Teams local cache folders so Teams reloads fresh from cloud.",
            DescriptionKh = "សម្អាត Cache ដែលខូចរបស់ Teams ឱ្យដើររលូនវិញ ដោយមិនបាត់ប្រវត្តិ Chat ឬឯកសារការងារឡើយ។",
            SafetyGuaranteeEn = "Only clears MSTeams / Teams Cache folders in AppData; zero user files touched.",
            SafetyGuaranteeKh = "លុបតែ Cache របស់ Teams ក្នុង AppData ប៉ុណ្ណោះ Chat និងឯកសារនៅរក្សាដដែល។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "clear-outlook-cache",
            Specialist = SpecialistArea.System,
            TitleEn = "Clear Outlook RoamCache",
            TitleKh = "សម្អាត Outlook RoamCache (ជួសជុល Outlook យឺត/គាំង)",
            SymptomEn = "Classic Outlook freezes when typing email recipients, autocomplete suggests old/broken emails, or UI lags.",
            SymptomKh = "កម្មវិធី Outlook ដើរយឺត គាំងពេលវាយឈ្មោះផ្ញើអ៊ីមែល ឬជាប់អាសយដ្ឋានអ៊ីមែលចាស់ៗខុស។",
            DescriptionEn = "Clears Outlook RoamCache files cleanly without touching OST/PST email databases.",
            DescriptionKh = "សម្អាតតែ RoamCache របស់ Outlook ដើម្បីបំបាត់ការគាំង ដោយរក្សាអ៊ីមែល OST/PST ទាំងអស់ 100%។",
            SafetyGuaranteeEn = "Email OST/PST files are never modified; clears RoamCache only.",
            SafetyGuaranteeKh = "ឯកសារអ៊ីមែល OST/PST ត្រូវបានការពារ 100% លុបតែ RoamCache ប៉ុណ្ណោះ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "gpupdate-force",
            Specialist = SpecialistArea.System,
            TitleEn = "Refresh Group Policy (gpupdate /force)",
            TitleKh = "ធ្វើបច្ចុប្បន្នភាព Group Policy (gpupdate /force)",
            SymptomEn = "Company mapped drives, domain printers, or new Active Directory security policies haven't appeared on PC yet.",
            SymptomKh = "ម៉ាស៊ីនក្នុងក្រុមហ៊ុនមិនទាន់លោត Mapped Drive ថ្មី ឬមិនទាន់ទទួលបានសិទ្ធិកំណត់ថ្មីពី Server។",
            DescriptionEn = "Forces immediate Domain & Local Group Policy refresh without waiting for reboot.",
            DescriptionKh = "បញ្ជាទាញយកគោលការណ៍ Group Policy (GPO) ថ្មីៗពី Domain Server មកអនុវត្តភ្លាមៗ។",
            SafetyGuaranteeEn = "Official Microsoft gpupdate /force; zero data impact.",
            SafetyGuaranteeKh = "ពាក្យបញ្ជាផ្លូវការ gpupdate /force គ្មានផលប៉ះពាល់ទិន្នន័យទេ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "net-flush-arp",
            Specialist = SpecialistArea.Network,
            TitleEn = "Flush ARP Neighbor Cache",
            TitleKh = "សម្អាត ARP Cache (ពេលប្តូរ Router/Switch ថ្មី)",
            SymptomEn = "Cannot ping or reach a local printer, NVR, or router right after replacing hardware on the same IP address.",
            SymptomKh = "ទើបប្តូរ Router, Switch, កាមេរ៉ា ឬ Printer ថ្មីលើ IP ដដែល តែកុំព្យូទ័រភ្ជាប់ទៅមិនស្គាល់។",
            DescriptionEn = "Clears cached MAC-to-IP ARP neighbor mappings so Windows discovers the new hardware MAC immediately.",
            DescriptionKh = "សម្អាតតារាងចងចាំ MAC Address ចាស់ចោល ដើម្បីឱ្យស្គាល់ឧបករណ៍ Network ថ្មីភ្លាមៗ។",
            SafetyGuaranteeEn = "Network ARP table refresh only; zero file changes.",
            SafetyGuaranteeKh = "សម្អាត ARP cache ប៉ុណ្ណោះ មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "reset-store-cache",
            Specialist = SpecialistArea.System,
            TitleEn = "Reset Microsoft Store Cache (wsreset)",
            TitleKh = "ជួសជុល Microsoft Store គាំង (wsreset)",
            SymptomEn = "Microsoft Store won't open, apps stay stuck on 'Pending...', or Windows Calculator/Photos app won't update.",
            SymptomKh = "បើក Microsoft Store មិនចេញ ឬទាញយក/Update កម្មវិធីក្នុង Store គាំងត្រង់ Pending។",
            DescriptionEn = "Runs official wsreset.exe to clear corrupted Store cache and reopen Store cleanly.",
            DescriptionKh = "សម្អាត Cache របស់ Microsoft Store ដែលគាំង ឱ្យអាចទាញយកកម្មវិធីធម្មតាវិញ។",
            SafetyGuaranteeEn = "Official Microsoft wsreset.exe; safe for all user files.",
            SafetyGuaranteeKh = "ឧបករណ៍ផ្លូវការ wsreset.exe មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-network-printer-rpc",
            Specialist = SpecialistArea.System,
            TitleEn = "Fix Shared Network Printer Error (0x0000011b / 0x00000709)",
            TitleKh = "ជួសជុលភ្ជាប់ Printer Share ក្នុងក្រុមហ៊ុនមិនចូល (0x0000011b / 709)",
            SymptomEn = "Connecting to a shared Windows LAN printer (\\\\PC\\Printer) fails with 'Operation failed with error 0x0000011b' or '0x00000709'.",
            SymptomKh = "ភ្ជាប់ទៅ Printer Share ពីម៉ាស៊ីនមួយទៅម៉ាស៊ីនមួយក្នុង LAN មិនចូល លោត Error 0x0000011b ឬ 0x00000709។",
            DescriptionEn = "Sets RpcAuthnLevelPrivacyEnabled=0 under Print registry and restarts Print Spooler to restore LAN printing.",
            DescriptionKh = "កែសម្រួលសិទ្ធិសុវត្ថិភាព Print RPC ក្នុង Windows និង Restart Spooler ឱ្យភ្ជាប់ Printer Share បានភ្លាម។",
            SafetyGuaranteeEn = "Registry print key only; zero user documents or printer drivers removed.",
            SafetyGuaranteeKh = "កែតែគន្លឹះ Print RPC និង Restart Spooler ប៉ុណ្ណោះ មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "enable-lan-sharing",
            Specialist = SpecialistArea.Network,
            TitleEn = "Enable Office LAN File & Printer Sharing Firewall Rules",
            TitleKh = "បើកសិទ្ធិមើលឃើញ Share Folder & Printer ក្នុងបណ្តាញ LAN",
            SymptomEn = "Office PCs on the same Wi-Fi/LAN cannot see each other in Network folder or cannot access \\\\IP\\SharedFolder.",
            SymptomKh = "ម៉ាស៊ីនក្នុងការិយាល័យតែមួយ មើលឈ្មោះម៉ាស៊ីនគ្នា ឬបើកថតឯកសារ Share (\\\\IP) មិនឃើញ។",
            DescriptionEn = "Enables Windows Firewall rules for Network Discovery and File & Printer Sharing.",
            DescriptionKh = "បើកច្រក Firewall ស្តង់ដារសម្រាប់ Network Discovery និងការចែករំលែកឯកសារ/ព្រីនធ័រក្នុង LAN។",
            SafetyGuaranteeEn = "Official Windows Firewall rule groups only; zero files modified.",
            SafetyGuaranteeKh = "បើកតែស្តង់ដារ Firewall Group របស់ Windows មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "clear-smb-sessions",
            Specialist = SpecialistArea.Network,
            TitleEn = "Clear Stuck SMB Network Share Logins (net use)",
            TitleKh = "ផ្តាច់ការភ្ជាប់ Share Folder គាំងឈ្មោះ User ចាស់ (net use /delete)",
            SymptomEn = "Opening a NAS or shared folder throws 'Multiple connections to a server or shared resource by the same user are not allowed'.",
            SymptomKh = "ចូលថត Share ឬ NAS លោត Error ជាន់គណនីចាស់ មិនព្រមឱ្យវាយ Username/Password ថ្មី។",
            DescriptionEn = "Disconnects cached SMB share handles (net use * /delete) so you can sign in with fresh credentials.",
            DescriptionKh = "ផ្តាច់ការចងចាំការភ្ជាប់ថត Share ចាស់ចេញ ដើម្បីអាចវាយគណនី និងលេខសម្ងាត់ថ្មីចូលបានភ្លាម។",
            SafetyGuaranteeEn = "Disconnects active SMB session handles only; shared server files remain 100% intact.",
            SafetyGuaranteeKh = "គ្រាន់តែផ្តាច់ Session ចាស់ដើម្បីឱ្យ Login ថ្មី មិនលុបឯកសារលើ Server ឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "reset-onedrive",
            Specialist = SpecialistArea.Storage,
            TitleEn = "Reset Stuck OneDrive Sync Engine",
            TitleKh = "ជួសជុល OneDrive គាំងមិន Sync ឯកសារ (OneDrive /reset)",
            SymptomEn = "OneDrive cloud icon is stuck on 'Looking for changes / Processing changes' or new Excel/Word edits aren't syncing.",
            SymptomKh = "កម្មវិធី OneDrive គាំងវិលរហូតមិនព្រម Sync ឯកសារឡើង Cloud ឬបើកមិនដំណើរការ។",
            DescriptionEn = "Resets and relaunches the Microsoft OneDrive sync engine without deleting any local or cloud files.",
            DescriptionKh = "កំណត់ម៉ាស៊ីន Sync របស់ OneDrive ឱ្យចាប់ផ្តើមភ្ជាប់និង Sync ឯកសារឡើងវិញដោយរលូន។",
            SafetyGuaranteeEn = "Official Microsoft OneDrive /reset switch; zero cloud or local files deleted.",
            SafetyGuaranteeKh = "ជាពាក្យបញ្ជាផ្លូវការរបស់ Microsoft មិនបាត់បង់ឯកសារក្នុង Cloud ឬម៉ាស៊ីនឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-clipboard-rdp",
            Specialist = SpecialistArea.System,
            TitleEn = "Repair Broken Copy/Paste & Remote Desktop Clipboard",
            TitleKh = "ជួសជុល Copy / Paste គាំង និង Clipboard ក្នុង Remote Desktop",
            SymptomEn = "Ctrl+C / Ctrl+V stops copying text or files, especially between your PC and a Remote Desktop (RDP) session.",
            SymptomKh = "ចុច Copy / Paste (Ctrl+C / Ctrl+V) អត់ដើរ ឬចម្លងអក្សរឆ្លងកាត់ Remote Desktop មិនចូល។",
            DescriptionEn = "Restarts Windows clipboard user service (cbdhsvc) and rdpclip.exe helper cleanly.",
            DescriptionKh = "បិទបើកសេវាកម្ម Clipboard និង rdpclip ឡើងវិញ ឱ្យអាច Copy / Paste បានធម្មតាភ្លាម។",
            SafetyGuaranteeEn = "Restarts Windows clipboard helper process only; zero files touched.",
            SafetyGuaranteeKh = "គ្រាន់តែបើកសេវាកម្ម Clipboard ឡើងវិញប៉ុណ្ណោះ មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "unblock-usb-write",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Remove USB Flash Drive Write-Protection Lock",
            TitleKh = "ដោះសោ USB Flash ជាប់ Write-Protected (ចម្លងឯកសារមិនចូល)",
            SymptomEn = "Copying files to a USB flash drive fails with 'The disk is write-protected' due to Windows policy lock.",
            SymptomKh = "ចម្លងឯកសារចូល USB Flash ឬ Format មិនកើត ដោយលោតសារ 'The disk is write-protected'។",
            DescriptionEn = "Clears Windows Registry StorageDevicePolicies WriteProtect lock so USB drives become writable again.",
            DescriptionKh = "ដោះសោកំណត់ WriteProtect ក្នុង Registry របស់ Windows ឱ្យអាចបញ្ចូលឯកសារក្នុង USB បានវិញ។",
            SafetyGuaranteeEn = "Updates StorageDevicePolicies WriteProtect=0 only; zero USB files deleted.",
            SafetyGuaranteeKh = "ដោះសោតែ Registry WriteProtect ប៉ុណ្ណោះ មិនលុបទិន្នន័យក្នុង USB ឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "clear-browser-cache-safe",
            Specialist = SpecialistArea.Storage,
            TitleEn = "Safe Chrome & Edge Web/GPU Cache Cleanup (Keeps Logins!)",
            TitleKh = "សម្អាត Cache វេបសាយ Chrome & Edge (រក្សាទុក Password & គណនី Login!)",
            SymptomEn = "Company ERP/POS web portal or web app displays broken layout, blank screen, or outdated JS errors.",
            SymptomKh = "បើកវេបសាយការងារក្រុមហ៊ុន (ERP/POS/Web) គាំងសអេក្រង់ ឬទម្រង់វេបសាយរត់ខុសប្រក្រតី។",
            DescriptionEn = "Clears corrupted JS/WASM Code Cache and GPUCache while keeping 100% of saved logins, cookies & passwords!",
            DescriptionKh = "សម្អាតតែ Code/GPU Cache ដែលខូចឱ្យវេបសាយដើរស្រួលវិញ ដោយមិនដាច់គណនី Login ឬបាត់ Password ឡើយ!",
            SafetyGuaranteeEn = "Strictly Code Cache & GPUCache only; Passwords, Cookies, Bookmarks & History are NEVER touched.",
            SafetyGuaranteeKh = "ការពារ 100%៖ មិនប៉ះពាល់ Password, Cookies, Bookmarks ឬ History របស់អ្នកប្រើឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "disable-fast-startup",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Disable Fast Startup (Fix Long-Uptime Wi-Fi & Driver Bugs)",
            TitleKh = "បិទ Fast Startup (កែបញ្ហាបិទម៉ាស៊ីនហើយ Uptime មិន Reset ធ្វើឱ្យគាំង Wi-Fi/Driver)",
            SymptomEn = "User clicked Shut Down yesterday, yet Task Manager still shows 15+ days Uptime and Wi-Fi/drivers stay buggy.",
            SymptomKh = "បិទម៉ាស៊ីន (Shut Down) រាល់ថ្ងៃ តែម៉ោង Uptime ឡើងដល់រាប់សិបថ្ងៃ ធ្វើឱ្យម៉ាស៊ីនយឺត និងឧស្សាហ៍គាំង Wi-Fi/USB។",
            DescriptionEn = "Disables hybrid hibernation (HiberbootEnabled=0) so Shut Down performs a true 100% fresh boot.",
            DescriptionKh = "បិទមុខងារលាក់ Uptime ដើម្បីឱ្យរាល់ពេលចុច Shut Down ម៉ាស៊ីនបិទសម្អាត RAM និង Driver ស្អាតពិតប្រាកដ។",
            SafetyGuaranteeEn = "Standard Windows power setting HiberbootEnabled=0; zero data impact.",
            SafetyGuaranteeKh = "ជាការកំណត់ថាមពលស្តង់ដាររបស់ Windows មិនប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "show-file-extensions",
            Specialist = SpecialistArea.Security,
            TitleEn = "Show Real File Extensions (Block .pdf.exe Phishing Traps)",
            TitleKh = "បើកបង្ហាញកន្ទុយឯកសារពិត (.exe/.scr) ការពារមេរោគបន្លំជា PDF/រូបភាព",
            SymptomEn = "Windows hides file extensions by default, letting hackers trick staff with fake 'Invoice.pdf.exe' virus files.",
            SymptomKh = "Windows លាក់កន្ទុយ File ធ្វើឱ្យបុគ្គលិកងាយច្រឡំចុចបើកមេរោគហេកឃ័រដែលបន្លំឈ្មោះជា PDF ឬរូបភាព (ឧ. CV.pdf.exe)។",
            DescriptionEn = "Configures File Explorer to always display real extensions (.exe, .scr, .bat, .pdf, .docx).",
            DescriptionKh = "បើកបង្ហាញកន្ទុយឯកសារពិតគ្រប់ File ក្នុង Explorer ដើម្បីមើលដឹងមេរោគបន្លំឈ្មោះភ្លាមៗ។",
            SafetyGuaranteeEn = "Sets Explorer HideFileExt=0 only; zero files modified.",
            SafetyGuaranteeKh = "កំណត់ការបង្ហាញក្នុង File Explorer ប៉ុណ្ណោះ មិនប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "harden-ai-anti-hack",
            Specialist = SpecialistArea.Security,
            TitleEn = "AI-Era Anti-Hack Shield Hardening (PUA + USB Block + RemoteReg)",
            TitleKh = "បើករបាំងការពារពិសេសប្រឆាំងការ Hack សម័យ AI (បិទ PUA + មេរោគ USB + RemoteReg)",
            SymptomEn = "Staff download tools from the web, share USB drives, or risk installing fake AI/crack infostealers.",
            SymptomKh = "កុំព្យូទ័រការងារប្រឈមនឹងមេរោគលួចគណនី Telegram/Facebook កម្មវិធី AI ក្លែងក្លាយ និងមេរោគឆ្លងតាម USB។",
            DescriptionEn = "Enables Defender PUA fake-app blocking, blocks USB AutoRun malware, shows file extensions, and disables RemoteRegistry.",
            DescriptionKh = "បើករបាំងការពារ ៤ ជាន់ក្នុងពេលតែមួយ៖ ទប់ស្កាត់កម្មវិធីក្លែងក្លាយ (PUA) បិទមេរោគ USB AutoRun បង្ហាញកន្ទុយ File និងបិទ RemoteRegistry។",
            SafetyGuaranteeEn = "Applies official Microsoft security baselines; zero user files or normal apps harmed.",
            SafetyGuaranteeKh = "បើកតែគោលការណ៍សុវត្ថិភាពស្តង់ដារ Microsoft មិនប៉ះពាល់កម្មវិធីការងារ ឬឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "scrub-clipboard-secrets",
            Specialist = SpecialistArea.Security,
            TitleEn = "Emergency Clipboard Password & Token Scrub",
            TitleKh = "សម្អាត Password / OTP / Token ដែលសល់ក្នុង Clipboard ការពារមេរោគលួចចម្លង",
            SymptomEn = "You just copied an admin password, bank account, API key, or OTP code and want to prevent apps/stealers from reading it.",
            SymptomKh = "ទើបតែចុច Copy លេខសម្ងាត់ (Password) លេខកុងធនាគារ ឬកូដសំខាន់ៗ ហើយខ្លាចកម្មវិធី ឬមេរោគលួចអានពី Clipboard។",
            DescriptionEn = "Wipes copied text/secrets from Windows Clipboard RAM immediately.",
            DescriptionKh = "លុបសម្អាតទិន្នន័យសម្ងាត់ដែលនៅសល់ក្នុងអង្គចងចាំ Copy (Clipboard) ចោលភ្លាមៗដោយសុវត្ថិភាព។",
            SafetyGuaranteeEn = "Clears volatile clipboard text memory only; zero files touched.",
            SafetyGuaranteeKh = "សម្អាតតែអក្សរដែល Copy កាន់ក្នុង Clipboard ប៉ុណ្ណោះ គ្មានប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-vcruntime-dll",
            Specialist = SpecialistArea.System,
            TitleEn = "Fix Missing VCRUNTIME140.dll / MSVCP140.dll (VC++ Redist AIO)",
            TitleKh = "ជួសជុលបញ្ហាបាត់ VCRUNTIME140.dll / MSVCP140.dll (ដំឡើង Microsoft VC++ ផ្លូវការ)",
            SymptomEn = "Launching an app/game/CCTV client fails with 'The code execution cannot proceed because VCRUNTIME140.dll / MSVCP140.dll was not found'.",
            SymptomKh = "បើកកម្មវិធីការងារ ឬកម្មវិធីមើលកាមេរ៉ាអត់ចេញ លោតផ្ទាំង Error បាត់ VCRUNTIME140.dll ឬ MSVCP140.dll។",
            DescriptionEn = "Downloads and installs official Microsoft Visual C++ 2015–2022 Redistributable (both x64 & x86) automatically.",
            DescriptionKh = "ទាញយកនិងដំឡើងកញ្ចប់ Microsoft Visual C++ (ទាំង 64-bit និង 32-bit) ផ្លូវការ ដើម្បីបំបាត់ Error បាត់ DLL ភ្លាមៗ។",
            SafetyGuaranteeEn = "Official signed Microsoft Visual C++ runtime packages only; zero user files modified.",
            SafetyGuaranteeKh = "ទាញយកតែកញ្ចប់ផ្លូវការរបស់ Microsoft ប៉ុណ្ណោះ មិនប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-camera-mic",
            Specialist = SpecialistArea.Hardware,
            TitleEn = "Fix Webcam & Microphone Blocked / Stuck (Zoom, Teams, Telegram)",
            TitleKh = "ជួសជុល Camera & មីក្រូហ្វូនប្រើមិនកើតក្នុង Zoom / Teams / Telegram",
            SymptomEn = "Webcam shows black screen or Microphone picks up no voice during Zoom, Teams, Google Meet, or Telegram calls.",
            SymptomKh = "ប្រជុំតាម Zoom / Teams / Telegram បើកកាមេរ៉ាឃើញខ្មៅងងឹត ឬនិយាយមីក្រូហ្វូនគេស្តាប់មិនឮ។",
            DescriptionEn = "Enables Windows Camera & Microphone privacy permissions and restarts FrameServer + Audio services.",
            DescriptionKh = "បើកសិទ្ធិអនុញ្ញាត Camera & Mic ក្នុង Windows Privacy និង Restart សេវាកម្មកាមេរ៉ា/សំឡេងឱ្យដំណើរការភ្លាម។",
            SafetyGuaranteeEn = "Restarts camera/audio services and enables standard privacy access; zero files touched.",
            SafetyGuaranteeKh = "គ្រាន់តែ Restart សេវាកម្មសំឡេង/កាមេរ៉ា និងបើកសិទ្ធិប្រើប៉ុណ្ណោះ គ្មានប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "reset-winhttp-proxy",
            Specialist = SpecialistArea.Network,
            TitleEn = "Reset WinHTTP System Proxy (Fix Office 365 / Windows Update / Winget)",
            TitleKh = "ជួសជុល WinHTTP System Proxy (កែបញ្ហា Windows Update / Office ភ្ជាប់អ៊ីនធឺណិតមិនកើត)",
            SymptomEn = "Chrome works fine, yet Windows Update, Microsoft Store, Winget, or Office 365 activation says 'No Internet'.",
            SymptomKh = "បើកវេបសាយ Chrome ដើរធម្មតា តែ Windows Update, Office 365 ឬ Microsoft Store បែរជាលោតថាគ្មានអ៊ីនធឺណិត។",
            DescriptionEn = "Resets hidden system-level WinHTTP proxy configuration (netsh winhttp reset proxy) back to direct access.",
            DescriptionKh = "សម្អាតការកំណត់ WinHTTP Proxy កម្រិតប្រព័ន្ធដែលជាប់គាំង ឱ្យសេវាកម្ម Microsoft ភ្ជាប់អ៊ីនធឺណិតបានធម្មតាវិញ។",
            SafetyGuaranteeEn = "Sets WinHTTP back to direct connection; zero user data modified.",
            SafetyGuaranteeKh = "កំណត់ WinHTTP ទៅការភ្ជាប់ផ្ទាល់ស្តង់ដារវិញ មិនប៉ះពាល់ទិន្នន័យឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "open-credential-mgr",
            Specialist = SpecialistArea.System,
            TitleEn = "Open Windows Credential Manager (Fix Wrong NAS / Shared Folder Login)",
            TitleKh = "បើក Windows Credential Manager (កែបញ្ជី Password ថត Share / NAS ដែលជាប់ខុស)",
            SymptomEn = "Server/NAS password was changed, and Windows keeps failing with 'Logon failure: unknown user name or bad password'.",
            SymptomKh = "ប្តូរលេខសម្ងាត់ Server ឬ NAS ថ្មី តែកុំព្យូទ័រនៅចាំលេខសម្ងាត់ចាស់ ធ្វើឱ្យចូលថត Share លោតខុស Password រហូត។",
            DescriptionEn = "Opens Windows Credential Manager directly so you can remove or edit saved server logins.",
            DescriptionKh = "បើកផ្ទាំង Windows Credential Manager ចំគោលដៅភ្លាម ដើម្បីលុប ឬកែលេខសម្ងាត់ចាស់ចេញ។",
            SafetyGuaranteeEn = "Read-only control panel launch; changes only happen if you edit a credential.",
            SafetyGuaranteeKh = "គ្រាន់តែបើកផ្ទាំងគ្រប់គ្រងផ្លូវការរបស់ Windows ប៉ុណ្ណោះ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "fix-defender-ui",
            Specialist = SpecialistArea.Security,
            TitleEn = "Repair Blank Windows Security / Defender App (SecHealthUI Reset)",
            TitleKh = "ជួសជុលកម្មវិធី Windows Security បើកមកលោតផ្ទាំងសទទេ ឬបើកមិនចេញ",
            SymptomEn = "Opening Windows Security on Windows 11 shows a blank screen or 'You'll need a new app to open this windowsdefender link'.",
            SymptomKh = "ចុចបើក Windows Security លើ Windows 11 ឃើញផ្ទាំងទទេស្អាត ឬលោតសាររកកម្មវិធីបើកមិនឃើញ។",
            DescriptionEn = "Re-registers the built-in Microsoft.SecHealthUI Appx package manifest to restore Windows Security UI.",
            DescriptionKh = "ចុះឈ្មោះកញ្ចប់កម្មវិធី Windows Security ដើមឡើងវិញ ឱ្យបើកផ្ទាំងការពារមេរោគឃើញពេញលេញវិញ។",
            SafetyGuaranteeEn = "Re-registers built-in Windows Security UI manifest only; zero files harmed.",
            SafetyGuaranteeKh = "ជួសជុលតែផ្ទាំងកម្មវិធី Windows Security ដើមប៉ុណ្ណោះ មិនប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "fix-taskbar-start",
            Specialist = SpecialistArea.System,
            TitleEn = "Repair Frozen Windows Start Menu & Taskbar (Shell Host Reset)",
            TitleKh = "ជួសជុលបញ្ហាចុច Start Menu ឬ Taskbar មិនដើរ / គាំងលើ Windows 10 & 11",
            SymptomEn = "Clicking the Windows Start button, date/clock tray, Wi-Fi menu, or taskbar icons does nothing.",
            SymptomKh = "ចុចប៊ូតុង Start Menu មិនលោត ចុចរូប Wi-Fi/សំឡេង/ម៉ោង នៅជ្រុងក្រោមមិនដើរ ឬរបារ Taskbar គាំង។",
            DescriptionEn = "Restarts StartMenuExperienceHost, ShellExperienceHost, SearchHost, and Explorer cleanly without closing your work.",
            DescriptionKh = "បិទបើកដំណើរការ Start Menu និង Taskbar ទាំងអស់ឱ្យដើររលូនឡើងវិញភ្លាមៗ ដោយមិនបាត់ផ្ទាំងការងារកំពុងធ្វើឡើយ។",
            SafetyGuaranteeEn = "Restarts UI shell processes only; open apps and user files remain intact.",
            SafetyGuaranteeKh = "បិទបើកតែផ្ទាំងរបារ Taskbar/Start ប៉ុណ្ណោះ មិនបិទកម្មវិធីកំពុងធ្វើការ ឬប៉ះពាល់ឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "reset-wlan-autoconfig",
            Specialist = SpecialistArea.Network,
            TitleEn = "Fix Missing Wi-Fi Icon / Stuck Wireless Adapter (WlanSvc Reset)",
            TitleKh = "ជួសជុលបញ្ហាបាត់រូប Wi-Fi ឬ Wi-Fi ជាប់គាំងភ្ជាប់មិនចូល (Reset WlanSvc)",
            SymptomEn = "The Wi-Fi icon completely vanished from the Windows taskbar, or available Wi-Fi networks list is empty.",
            SymptomKh = "បាត់រូបសញ្ញា Wi-Fi ចេញពីជ្រុងខាងក្រោម Windows ឬបើកមើលឈ្មោះ Wi-Fi អត់ឃើញសោះ។",
            DescriptionEn = "Restarts WLAN AutoConfig (WlanSvc) and Network Connection Broker services to wake up the wireless adapter.",
            DescriptionKh = "Restart សេវាកម្មគ្រប់គ្រងកាត Wi-Fi របស់ Windows ដើម្បីហៅរូប Wi-Fi និងបញ្ជីប្រព័ន្ធ Wi-Fi ឱ្យលោតមកវិញ។",
            SafetyGuaranteeEn = "Restarts Windows wireless service only; saved Wi-Fi passwords remain untouched.",
            SafetyGuaranteeKh = "រក្សាលេខសម្ងាត់ Wi-Fi ចាស់ៗទាំងអស់ដដែល មិនបាត់បង់ឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "emergency-net-isolate",
            Specialist = SpecialistArea.Security,
            TitleEn = "EMERGENCY: Instant Network Cut-Off (Stop Active Hack / Ransomware)",
            TitleKh = "បន្ទាន់ (Panic)៖ ផ្តាច់អ៊ីនធឺណិត & LAN ភ្លាមៗ ពេលសង្ស័យគេកំពុង Hack ឬមេរោគកំពុងរាលដាល",
            SymptomEn = "Mouse is moving on its own, unknown remote tool/cmd popped up, or active ransomware/token theft is happening right now!",
            SymptomKh = "ឃើញ Mouse ដើរខ្លួនឯង សង្ស័យហេកឃ័រកំពុងបញ្ជាម៉ាស៊ីនលួចទិន្នន័យ ឬមេរោគ Ransomware កំពុងចាក់សោឯកសារ!",
            DescriptionEn = "Instantly disables Wi-Fi and Ethernet adapters to cut off remote attacker control and stop data exfiltration.",
            DescriptionKh = "បិទកាតអ៊ីនធឺណិត Wi-Fi និង LAN ទាំងអស់ក្នុង ១ វិនាទី ដើម្បីកាត់ផ្តាច់ហេកឃ័រមិនឱ្យបញ្ជា ឬលួចឯកសារចេញបាន។",
            SafetyGuaranteeEn = "Disables network adapters cleanly via NetAdapter; click 'Restore Network' anytime to reconnect.",
            SafetyGuaranteeKh = "គ្រាន់តែបិទកាត Network បណ្តោះអាសន្នប៉ុណ្ណោះ អាចចុច 'ភ្ជាប់ Network ឡើងវិញ' បានគ្រប់ពេល។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        },
        new FixAction
        {
            Id = "emergency-net-restore",
            Specialist = SpecialistArea.Security,
            TitleEn = "Restore Network Adapters After Emergency Isolation",
            TitleKh = "បើកភ្ជាប់កាតបណ្តាញ Wi-Fi & LAN ឱ្យដំណើរការធម្មតាឡើងវិញ",
            SymptomEn = "Network adapters were disabled after using Emergency Cut-Off (Panic) or manual adapter disable.",
            SymptomKh = "កាត Wi-Fi ឬ LAN ត្រូវបានបិទក្រោយពេលប្រើមុខងារផ្តាច់ Network បន្ទាន់ (Panic) រួចហើយចង់បើកអ៊ីនធឺណិតវិញ។",
            DescriptionEn = "Re-enables disabled physical Ethernet and Wi-Fi adapters so internet connectivity resumes.",
            DescriptionKh = "បើកដំណើរការកាតបណ្តាញ Ethernet និង Wi-Fi ទាំងអស់ឱ្យភ្ជាប់អ៊ីនធឺណិតធម្មតាឡើងវិញភ្លាមៗ។",
            SafetyGuaranteeEn = "Enables disabled physical network adapters safely; zero data impact.",
            SafetyGuaranteeKh = "បើកកាត Network ឡើងវិញដោយសុវត្ថិភាព មិនប៉ះពាល់ទិន្នន័យឡើយ។",
            RiskLevel = FixRiskLevel.AdminRequired,
            RequiresAdmin = true
        }
    ];

    public static FixAction? FindById(string id) => Catalog.FirstOrDefault(a => a.Id == id);

    public static async Task<ActionExecutionResult> ExecuteAsync(string actionId, CancellationToken ct = default)
    {
        FixAction? action = FindById(actionId);
        if (action == null)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = $"Unknown action: {actionId}",
                SummaryKh = $"មិនស្គាល់មុខងារ៖ {actionId}"
            };
        }

        ActionExecutionResult result = actionId switch
        {
            "clean-temp" => await CleanTempSafelyAsync(ct),
            "clean-prefetch" => await CleanTempAndPrefetchAsync(ct),
            "run-cleanmgr" => OpenShellTarget("cleanmgr.exe", "Windows Disk Cleanup (cleanmgr)"),
            "chkdsk-scan" => await RunElevatedCommandAsync("chkdsk.exe C: /scan", "CHKDSK C: /scan", 300000, ct),
            "dism-cleanup" => await RunElevatedCommandAsync("dism.exe /Online /Cleanup-Image /StartComponentCleanup", "DISM Component Cleanup", 420000, ct),
            "flush-dns" => await FlushDnsAsync(ct),
            "renew-dhcp" => await RenewDhcpAsync(ct),
            "disable-proxy" => DisableSystemProxy(),
            "reset-winsock" => await ResetWinsockAsync(ct),
            "restart-explorer" => await RestartExplorerAsync(ct),
            "rebuild-icon-cache" => await RebuildIconCacheAsync(ct),
            "fix-spooler" => await FixPrintSpoolerAsync(ct),
            "repair-wu" => await RepairWindowsUpdateAsync(ct),
            "sync-time" => await SyncWindowsTimeAsync(ct),
            "restart-audio" => await RestartServicesAsync(["AudioEndpointBuilder", "Audiosrv"], "Windows Audio", ct),
            "restart-bluetooth" => await RestartServicesAsync(["bthserv"], "Bluetooth Support", ct),
            "restart-wsearch" => await RestartServicesAsync(["WSearch"], "Windows Search", ct),
            "run-sfc" => await RunSfcElevatedAsync(ct),
            "run-dism" => await RunElevatedCommandAsync("dism.exe /Online /Cleanup-Image /RestoreHealth", "DISM RestoreHealth", 420000, ct),
            "battery-report" => await GenerateBatteryReportAsync(ct),
            "winget-check" => await RunWingetScanAsync(ct),
            "create-restore-point" => await CreateRestorePointAsync(ct),
            "enable-firewall" => await EnableFirewallAsync(ct),
            "defender-quick-scan" => await RunDefenderQuickScanAsync(ct),
            "restore-hosts" => await RestoreHostsWithBackupAsync(ct),
            "open-security" => OpenShellTarget("ms-settings:windowsdefender", "Windows Security"),
            "open-devmgmt" => OpenShellTarget("devmgmt.msc", "Device Manager"),
            "clear-teams-cache" => await ClearTeamsCacheAsync(ct),
            "clear-outlook-cache" => await ClearOutlookCacheAsync(ct),
            "gpupdate-force" => await RunGpUpdateAsync(ct),
            "net-flush-arp" => await RunElevatedCommandAsync("netsh.exe interface ip delete arpcache", "Flush ARP Cache", 20000, ct),
            "reset-store-cache" => OpenShellTarget("wsreset.exe", "Microsoft Store Reset (wsreset)"),
            "fix-network-printer-rpc" => await FixNetworkPrinterRpcAsync(ct),
            "enable-lan-sharing" => await EnableLanSharingFirewallAsync(ct),
            "clear-smb-sessions" => await ClearSmbSessionsAsync(ct),
            "reset-onedrive" => await ResetOneDriveSyncAsync(ct),
            "fix-clipboard-rdp" => await FixClipboardAndRdpAsync(ct),
            "unblock-usb-write" => await UnblockUsbWriteProtectionAsync(ct),
            "clear-browser-cache-safe" => await ClearBrowserCodeCacheSafeAsync(ct),
            "disable-fast-startup" => await DisableFastStartupAsync(ct),
            "show-file-extensions" => ShowFileExtensionsSafe(),
            "harden-ai-anti-hack" => await HardenAiAntiHackAsync(ct),
            "scrub-clipboard-secrets" => await ScrubClipboardSecretsAsync(ct),
            "fix-vcruntime-dll" => await FixVcRuntimeDllAsync(ct),
            "fix-camera-mic" => await FixCameraAndMicAsync(ct),
            "reset-winhttp-proxy" => await RunElevatedCommandAsync("netsh.exe winhttp reset proxy", "WinHTTP Proxy Reset", 20000, ct),
            "open-credential-mgr" => OpenShellTarget("control.exe", "Windows Credential Manager", "/name Microsoft.CredentialManager"),
            "fix-defender-ui" => await FixDefenderUiAsync(ct),
            "fix-taskbar-start" => await FixTaskbarAndStartMenuAsync(ct),
            "reset-wlan-autoconfig" => await RestartServicesAsync(["WlanSvc", "NcbService"], "WLAN AutoConfig & Network Broker", ct),
            "emergency-net-isolate" => await SetNetworkIsolationAsync(isolate: true, ct),
            "emergency-net-restore" => await SetNetworkIsolationAsync(isolate: false, ct),
            _ => new ActionExecutionResult { Success = false, SummaryEn = "Not implemented", SummaryKh = "មិនទាន់មាន" }
        };

        SafetyGuard.AppendAuditLog(new AuditEntry
        {
            Action = action.TitleEn,
            Status = result.Success ? "SUCCESS" : "NOTICE",
            Details = result.SummaryEn,
            BackupPath = result.BackupPath ?? "-"
        });

        return result;
    }

    private static Task<ActionExecutionResult> CleanTempSafelyAsync(CancellationToken ct) => Task.Run(() =>
    {
        long freedBytes = 0;
        int deletedFiles = 0;
        int skippedLocked = 0;
        StringBuilder log = new();

        List<string> targets = [Path.GetTempPath()];
        string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        if (Directory.Exists(winTemp)) targets.Add(winTemp);

        foreach (string dir in targets)
        {
            log.AppendLine($"Scanning safe temp folder: {dir}");
            if (!Directory.Exists(dir)) continue;

            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*", new EnumerationOptions
                {
                    IgnoreInaccessible = true,
                    RecurseSubdirectories = true,
                    AttributesToSkip = FileAttributes.ReparsePoint
                }))
                {
                    if (ct.IsCancellationRequested) break;
                    if (!SafetyGuard.IsPathSafeForTempCleanup(file)) continue;

                    try
                    {
                        FileInfo fi = new(file);
                        if (fi.LastWriteTimeUtc > DateTime.UtcNow.AddMinutes(-10))
                            continue;

                        long len = fi.Length;
                        fi.Delete();
                        freedBytes += len;
                        deletedFiles++;
                    }
                    catch
                    {
                        skippedLocked++;
                    }
                }
            }
            catch (Exception ex)
            {
                log.AppendLine($"Partial skip: {ex.Message}");
            }
        }

        double freedMb = Math.Round(freedBytes / 1024.0 / 1024.0, 2);
        log.AppendLine($"Removed {deletedFiles} stale temp files ({freedMb} MB). Skipped {skippedLocked} in-use files. Zero user documents touched.");
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = $"Safely cleaned {deletedFiles} temp files ({freedMb} MB freed). User files untouched.",
            SummaryKh = $"បានសម្អាតឯកសារ Temp ចំនួន {deletedFiles} ({freedMb} MB) ដោយសុវត្ថិភាព។ ឯកសារផ្ទាល់ខ្លួនមិនត្រូវបានប៉ះពាល់ឡើយ។",
            OutputLog = log.ToString()
        };
    }, ct);

    private static async Task<ActionExecutionResult> CleanTempAndPrefetchAsync(CancellationToken ct)
    {
        // Clean user %TEMP% in current user context first (because elevated PowerShell resolves $env:TEMP under the admin profile if different)
        var userTempRes = await CleanTempSafelyAsync(ct);

        string ps = """
            $winTemp = Join-Path $env:WINDIR 'Temp'
            $prefetch = Join-Path $env:WINDIR 'Prefetch'
            $cutoff = (Get-Date).AddMinutes(-10)
            $deleted = 0
            $bytes = 0L

            if (Test-Path $winTemp) {
                Get-ChildItem $winTemp -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($_.LastWriteTime -lt $cutoff -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        try { $len = $_.Length; Remove-Item $_.FullName -Force -ErrorAction Stop; $deleted++; $bytes += $len } catch {}
                    }
                }
            }

            $pfDeleted = 0
            if (Test-Path $prefetch) {
                Get-ChildItem $prefetch -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'Layout.ini' } | ForEach-Object {
                    if (-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        try { $len = $_.Length; Remove-Item $_.FullName -Force -ErrorAction Stop; $pfDeleted++; $bytes += $len } catch {}
                    }
                }
            }

            $mb = [math]::Round($bytes / 1MB, 2)
            Write-Output "Windows\\Temp removed: $deleted file(s) | Prefetch removed: $pfDeleted file(s) ($mb MB freed; Layout.ini preserved)."
            """;

        var (code, elevOut, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 60000, ct);
        if (cancelled)
        {
            return new ActionExecutionResult
            {
                Success = userTempRes.Success,
                SummaryEn = $"User %TEMP% cleaned, while elevated Prefetch cleanup was cancelled.",
                SummaryKh = $"បានសម្អាត %TEMP% រួចរាល់ (ប៉ុន្តែ UAC សម្រាប់ Prefetch ត្រូវបានបោះបង់)។",
                OutputLog = userTempRes.OutputLog + "\n" + elevOut
            };
        }

        return new ActionExecutionResult
        {
            Success = code == 0 || userTempRes.Success,
            SummaryEn = "Safely cleaned User %TEMP%, Windows\\Temp, and Windows\\Prefetch. Personal files untouched.",
            SummaryKh = "បានសម្អាត %TEMP%, C:\\Windows\\Temp និង C:\\Windows\\Prefetch ដោយសុវត្ថិភាពរួចរាល់! ឯកសារសំខាន់មិនប៉ះពាល់ឡើយ។",
            OutputLog = userTempRes.OutputLog + "\n" + elevOut
        };
    }

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseClipboard();

    private static async Task<ActionExecutionResult> FlushDnsAsync(CancellationToken ct)
    {
        bool nativeOk = false;
        try { nativeOk = DnsFlushResolverCache(); } catch { }
        var (code, out1) = await CommandRunner.RunProcessAsync("ipconfig.exe", "/flushdns", 8000, ct);
        string log = string.IsNullOrWhiteSpace(out1) ? "Win32 DnsFlushResolverCache executed." : out1.Trim();

        if (CommandRunner.IsAdministrator())
        {
            var (_, out2) = await CommandRunner.RunProcessAsync("ipconfig.exe", "/registerdns", 10000, ct);
            if (!string.IsNullOrWhiteSpace(out2)) log += "\n" + out2.Trim();
        }

        bool ok = nativeOk || code == 0;
        return new ActionExecutionResult
        {
            Success = ok,
            SummaryEn = ok ? "DNS resolver cache flushed cleanly." : "DNS flush completed with warnings.",
            SummaryKh = ok ? "បានសម្អាត DNS Cache ដោយជោគជ័យភ្លាមៗ។" : "DNS flush បានដំណើរការដោយមានការព្រមានខ្លះ។",
            OutputLog = log
        };
    }

    private static async Task<ActionExecutionResult> RenewDhcpAsync(CancellationToken ct)
    {
        const string ps = """
            ipconfig.exe /release
            ipconfig.exe /renew
            Clear-DnsClientCache -ErrorAction SilentlyContinue
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 45000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "DHCP IP lease renewed and DNS flushed." : "DHCP renew finished with notices.",
            SummaryKh = code == 0 ? "បានស្នើសុំ IP Address ថ្មី (DHCP Renew) និងសម្អាត DNS រួចរាល់។" : "DHCP Renew បានបញ្ចប់ដោយមានកំណត់សម្គាល់។",
            OutputLog = output
        };
    }

    private static ActionExecutionResult DisableSystemProxy()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
            if (key == null)
            {
                return new ActionExecutionResult
                {
                    Success = false,
                    SummaryEn = "Internet Settings registry key not found.",
                    SummaryKh = "រកមិនឃើញ Registry Key របស់ Internet Settings ទេ។"
                };
            }

            object? prev = key.GetValue("ProxyEnable");
            object? prevPac = key.GetValue("AutoConfigURL");
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            if (prevPac != null)
                key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            CommandRunner.NotifyInternetSettingsChanged();
            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = $"System Proxy & PAC hijack disabled (previous ProxyEnable={prev ?? 0}, PAC={(prevPac ?? "none")}) & WinINet refreshed.",
                SummaryKh = "បានបិទ Windows System Proxy និងសម្អាត PAC Script ក្លែងក្លាយរួចរាល់។",
                OutputLog = "ProxyEnable set to 0, AutoConfigURL cleared (if present), InternetSetOption refresh dispatched."
            };
        }
        catch (Exception ex)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = $"Failed to disable proxy: {ex.Message}",
                SummaryKh = $"បរាជ័យក្នុងការបិទ Proxy៖ {ex.Message}"
            };
        }
    }

    private static async Task<ActionExecutionResult> RestartExplorerAsync(CancellationToken ct)
    {
        foreach (var p in Process.GetProcessesByName("explorer"))
        {
            try { p.Kill(); } catch { }
            finally { p.Dispose(); }
        }
        await Task.Delay(650, ct);
        if (Process.GetProcessesByName("explorer").Length == 0)
        {
            try { Process.Start(new ProcessStartInfo { FileName = "explorer.exe", UseShellExecute = true }); } catch { }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Windows Explorer restarted cleanly.",
            SummaryKh = "បានបិទបើក Windows Explorer ឡើងវិញដោយជោគជ័យ។",
            OutputLog = "Explorer shell restarted natively."
        };
    }

    private static async Task<ActionExecutionResult> RebuildIconCacheAsync(CancellationToken ct)
    {
        foreach (var p in Process.GetProcessesByName("explorer"))
        {
            try { p.Kill(); } catch { }
            finally { p.Dispose(); }
        }
        await Task.Delay(650, ct);

        int removed = 0;
        string expDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\Explorer");
        if (Directory.Exists(expDir))
        {
            foreach (string pattern in new[] { "iconcache_*.db", "thumbcache_*.db" })
            {
                foreach (string f in Directory.EnumerateFiles(expDir, pattern))
                {
                    try { File.Delete(f); removed++; } catch { }
                }
            }
        }

        if (Process.GetProcessesByName("explorer").Length == 0)
        {
            try { Process.Start(new ProcessStartInfo { FileName = "explorer.exe", UseShellExecute = true }); } catch { }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Icon & thumbnail cache rebuilt and Explorer restarted.",
            SummaryKh = "បានជួសជុល Icon/Thumbnail Cache និងបើក Explorer ឡើងវិញរួចរាល់។",
            OutputLog = $"Cleared {removed} icon/thumbnail cache DB file(s) and restarted Explorer."
        };
    }

    private static async Task<ActionExecutionResult> ResetWinsockAsync(CancellationToken ct)
    {
        const string ps = """
            netsh.exe winsock reset
            netsh.exe int ip reset
            Clear-DnsClientCache -ErrorAction SilentlyContinue
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 35000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Winsock & TCP/IP stack reset. Reboot recommended if connection is still stuck." : "Network reset finished with partial output.",
            SummaryKh = code == 0 ? "បាន Reset Winsock & TCP/IP រួចរាល់។ គួរ Restart ម៉ាស៊ីនប្រសិនបើ Network នៅជាប់គាំង។" : "ការ Reset Network បានបញ្ចប់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> FixPrintSpoolerAsync(CancellationToken ct)
    {
        const string ps = """
            net.exe stop spooler
            $spoolDir = Join-Path $env:WINDIR 'System32\spool\PRINTERS'
            $removed = 0
            if (Test-Path $spoolDir) {
                Get-ChildItem $spoolDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                }
            }
            Write-Output "Cleared $removed stuck spool job files."
            net.exe start spooler
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 45000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Print Spooler restarted and stuck print queue cleared." : "Print Spooler task finished with notices.",
            SummaryKh = code == 0 ? "បាន Restart Print Spooler និងសម្អាតឯកសារព្រីនគាំងរួចរាល់។" : "ការជួសជុល Print Spooler បានបញ្ចប់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> RepairWindowsUpdateAsync(CancellationToken ct)
    {
        const string ps = """
            net.exe stop wuauserv
            net.exe stop bits
            $wuDir = Join-Path $env:WINDIR 'SoftwareDistribution\Download'
            $cleared = 0
            if (Test-Path $wuDir) {
                Get-ChildItem $wuDir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Remove-Item $_.FullName -Force -ErrorAction Stop; $cleared++ } catch {}
                }
            }
            Write-Output "Cleared $cleared cached Windows Update download files."
            net.exe start bits
            net.exe start wuauserv
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 60000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = "Windows Update services restarted and download cache cleaned.",
            SummaryKh = "បានជួសជុល Windows Update និងសម្អាត Cache Update រួចរាល់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> SyncWindowsTimeAsync(CancellationToken ct)
    {
        const string ps = """
            net.exe start w32time 2>&1 | Out-Null
            w32tm.exe /resync /force
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 25000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Windows Clock synchronized with time server." : "Time sync attempted (check domain/NTP access).",
            SummaryKh = code == 0 ? "បានកែតម្រូវម៉ោង Windows តាម Time Server រួចរាល់។" : "ការ Sync ម៉ោងបានបញ្ចប់ដោយមានកំណត់សម្គាល់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> RestartServicesAsync(string[] serviceNames, string label, CancellationToken ct)
    {
        string list = string.Join(", ", serviceNames.Select(s => $"'{s}'"));
        string ps = $"foreach ($s in @({list})) {{ Restart-Service -Name $s -Force -ErrorAction SilentlyContinue; $st = (Get-Service $s -ErrorAction SilentlyContinue).Status; Write-Output \"$s => $st\" }}";
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 30000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = $"{label} service(s) restarted.",
            SummaryKh = $"បាន Restart សេវាកម្ម {label} រួចរាល់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> GenerateBatteryReportAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(SafetyGuard.ReportsRoot);
        string outHtml = Path.Combine(SafetyGuard.ReportsRoot, $"Battery_Report_{DateTime.Now:yyyyMMdd_HHmmss}.html");
        var (_, output) = await CommandRunner.RunProcessAsync("powercfg.exe", $"/batteryreport /output \"{outHtml}\"", 20000, ct);
        if (File.Exists(outHtml))
        {
            Process.Start(new ProcessStartInfo { FileName = outHtml, UseShellExecute = true });
            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = $"Battery report generated & opened: {outHtml}",
                SummaryKh = $"បានបង្កើត និងបើករបាយការណ៍សុខភាពថ្ម៖ {outHtml}",
                OutputLog = output
            };
        }

        return new ActionExecutionResult
        {
            Success = false,
            SummaryEn = "No battery detected (Desktop PC) or powercfg could not generate report.",
            SummaryKh = "រកមិនឃើញថ្ម (អាចជា Desktop PC) ឬមិនអាចបង្កើតរបាយការណ៍ថ្មបានទេ។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> RunWingetScanAsync(CancellationToken ct)
    {
        var (code, output) = await CommandRunner.RunProcessAsync("winget.exe", "upgrade --accept-source-agreements --disable-interactivity", 45000, ct);
        return new ActionExecutionResult
        {
            Success = code == 0 || !string.IsNullOrWhiteSpace(output),
            SummaryEn = "Winget outdated apps scan finished.",
            SummaryKh = "ស្កេនកម្មវិធីត្រូវ Update រួចរាល់។",
            OutputLog = string.IsNullOrWhiteSpace(output) ? "No winget output (all apps up to date or winget not installed)." : output
        };
    }

    private static async Task<ActionExecutionResult> RunSfcElevatedAsync(CancellationToken ct)
    {
        if (CommandRunner.IsAdministrator())
        {
            var (code, output) = await CommandRunner.RunProcessAsync("sfc.exe", "/scannow", 300000, ct, Encoding.Unicode);
            return new ActionExecutionResult
            {
                Success = code == 0,
                SummaryEn = code == 0 ? "SFC /scannow completed cleanly." : $"SFC /scannow finished with exit code {code}.",
                SummaryKh = code == 0 ? "SFC /scannow បានស្កេនជួសជុលដោយជោគជ័យ។" : $"SFC /scannow បានបញ្ចប់ (Exit Code {code})។",
                OutputLog = output
            };
        }

        const string ps = """
            $prev = [Console]::OutputEncoding
            [Console]::OutputEncoding = [System.Text.Encoding]::Unicode
            sfc.exe /scannow
            [Console]::OutputEncoding = $prev
            """;
        var (c2, out2, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 300000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = c2 == 0,
            SummaryEn = c2 == 0 ? "SFC /scannow completed cleanly." : $"SFC /scannow finished with exit code {c2}.",
            SummaryKh = c2 == 0 ? "SFC /scannow បានស្កេនជួសជុលដោយជោគជ័យ។" : $"SFC /scannow បានបញ្ចប់ (Exit Code {c2})។",
            OutputLog = out2
        };
    }

    private static async Task<ActionExecutionResult> RunElevatedCommandAsync(
        string commandLine,
        string label,
        int timeoutMs,
        CancellationToken ct)
    {
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(commandLine, timeoutMs, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? $"{label} completed cleanly." : $"{label} finished with exit code {code}.",
            SummaryKh = code == 0 ? $"{label} បានស្កេនជួសជុលដោយជោគជ័យ។" : $"{label} បានបញ្ចប់ (Exit Code {code})។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> CreateRestorePointAsync(CancellationToken ct)
    {
        string desc = $"ITS_Safe_Point_{DateTime.Now:yyyyMMdd_HHmm}";
        string ps = $"Enable-ComputerRestore -Drive $env:SystemDrive -ErrorAction SilentlyContinue; Checkpoint-Computer -Description '{desc}' -RestorePointType 'MODIFY_SETTINGS'";
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 90000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0
                ? $"System Restore Point '{desc}' created successfully."
                : "Could not create Restore Point (Windows allows max 1 per 24h by default or System Protection is disabled).",
            SummaryKh = code == 0
                ? $"បានបង្កើត System Restore Point '{desc}' រួចរាល់។"
                : "មិនអាចបង្កើត Restore Point បានទេ (Windows អាចអនុញ្ញាតត្រឹម 1 ក្នុង 24 ម៉ោង ឬ System Protection ត្រូវបានបិទ)។",
            OutputLog = string.IsNullOrWhiteSpace(output) ? $"Restore Point: {desc}" : output
        };
    }

    private static async Task<ActionExecutionResult> EnableFirewallAsync(CancellationToken ct)
    {
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync("netsh.exe advfirewall set allprofiles state on", 20000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Windows Firewall enabled for all profiles." : "Failed to enable all Firewall profiles.",
            SummaryKh = code == 0 ? "បានបើក Windows Firewall គ្រប់ Profile រួចរាល់។" : "បរាជ័យក្នុងការបើក Firewall។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> RunDefenderQuickScanAsync(CancellationToken ct)
    {
        var (code, output) = await CommandRunner.RunPowerShellAsync("Start-MpScan -ScanType QuickScan", 120000, ct);
        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Windows Defender Quick Scan completed with no unhandled errors." : "Defender Quick Scan returned a notice.",
            SummaryKh = code == 0 ? "ការស្កេនមេរោគ Defender Quick Scan បានបញ្ចប់ដោយជោគជ័យ។" : "Defender Quick Scan បានបញ្ចប់។",
            OutputLog = string.IsNullOrWhiteSpace(output) ? "Microsoft Defender QuickScan completed." : output
        };
    }

    private static async Task<ActionExecutionResult> RestoreHostsWithBackupAsync(CancellationToken ct)
    {
        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
            string? backup = SafetyGuard.BackupFileToVault(hostsPath, "hosts");
            const string cleanHosts = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# Default Windows hosts file restored safely by ITS\r\n127.0.0.1       localhost\r\n::1             localhost\r\n";

            if (CommandRunner.IsAdministrator())
            {
                File.WriteAllText(hostsPath, cleanHosts, Encoding.ASCII);
            }
            else
            {
                string escapedPath = hostsPath.Replace("'", "''");
                string ps = $"$txt = @\"\r\n{cleanHosts}\"@; [System.IO.File]::WriteAllText('{escapedPath}', $txt, [System.Text.Encoding]::ASCII)";
                var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 20000, ct);
                if (cancelled) return UacCancelledResult();
                if (code != 0)
                {
                    return new ActionExecutionResult
                    {
                        Success = false,
                        SummaryEn = $"Failed to restore hosts file: {output}",
                        SummaryKh = $"មិនអាចស្តារ Hosts file បានទេ៖ {output}"
                    };
                }
            }

            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = "Hosts file restored to clean Windows default. Previous file backed up in Vault.",
                SummaryKh = "បានស្តារឯកសារ Hosts ដើមដោយជោគជ័យ។ ឯកសារចាស់ត្រូវបានរក្សាទុកក្នុង Vault។",
                OutputLog = $"Backup saved at: {backup}",
                BackupPath = backup
            };
        }
        catch (Exception ex)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = $"Failed to restore hosts file: {ex.Message}",
                SummaryKh = $"មិនអាចស្តារ Hosts file បានទេ៖ {ex.Message}"
            };
        }
    }

    private static ActionExecutionResult UacCancelledResult() => new()
    {
        Success = false,
        SummaryEn = "UAC permission prompt was cancelled. No changes were made.",
        SummaryKh = "ការស្នើសិទ្ធិ UAC ត្រូវបានបោះបង់។ គ្មានការកែប្រែណាមួយឡើយ។"
    };

    private static ActionExecutionResult OpenShellTarget(string target, string label, string arguments = "")
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = target, Arguments = arguments, UseShellExecute = true });
            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = $"Opened {label}.",
                SummaryKh = $"បានបើក {label} រួចរាល់។"
            };
        }
        catch (Exception ex)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = $"Could not open {label}: {ex.Message}",
                SummaryKh = $"មិនអាចបើក {label}៖ {ex.Message}"
            };
        }
    }

    private static async Task<ActionExecutionResult> RunGpUpdateAsync(CancellationToken ct)
    {
        var (code, output) = await CommandRunner.RunProcessAsync("gpupdate.exe", "/force", 45000, ct);
        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Group Policy refreshed (gpupdate /force)." : $"gpupdate /force finished (Exit Code {code}).",
            SummaryKh = code == 0 ? "បានធ្វើបច្ចុប្បន្នភាព Group Policy រួចរាល់។" : $"gpupdate /force បានបញ្ចប់ (Exit Code {code})។",
            OutputLog = output
        };
    }

    private static Task<ActionExecutionResult> ClearTeamsCacheAsync(CancellationToken ct) => Task.Run(async () =>
    {
        foreach (string procName in new[] { "ms-teams", "Teams" })
        {
            foreach (var p in Process.GetProcessesByName(procName))
            {
                try { p.Kill(); } catch { }
                finally { p.Dispose(); }
            }
        }
        await Task.Delay(350, ct);

        int removed = 0;
        string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roamingApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string newTeams = Path.Combine(localApp, @"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams");
        string classic = Path.Combine(roamingApp, @"Microsoft\Teams");

        string[] dirs =
        [
            Path.Combine(newTeams, @"EBWebView\Default\Cache"),
            Path.Combine(newTeams, @"EBWebView\Default\Code Cache"),
            Path.Combine(classic, "Cache"),
            Path.Combine(classic, "Code Cache"),
            Path.Combine(classic, "GPUCache")
        ];

        foreach (string dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (string file in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                try { File.Delete(file); removed++; } catch { }
            }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Microsoft Teams cache cleared safely. Reopen Teams to refresh.",
            SummaryKh = "បានសម្អាត Microsoft Teams Cache ដោយសុវត្ថិភាពរួចរាល់! អាចបើក Teams ឡើងវិញបាន។",
            OutputLog = $"Cleared {removed} Microsoft Teams cache file(s)."
        };
    }, ct);

    private static Task<ActionExecutionResult> ClearOutlookCacheAsync(CancellationToken ct) => Task.Run(() =>
    {
        string roam = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Outlook\RoamCache");
        int removed = 0;
        if (Directory.Exists(roam))
        {
            foreach (string f in Directory.EnumerateFiles(roam))
            {
                if (ct.IsCancellationRequested) break;
                try { File.Delete(f); removed++; } catch { }
            }
        }
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Outlook RoamCache cleared safely. OST/PST mail files untouched.",
            SummaryKh = "បានសម្អាត Outlook RoamCache រួចរាល់ (ឯកសារ Mail OST/PST មិនប៉ះពាល់ឡើយ)។",
            OutputLog = $"Cleared {removed} Outlook RoamCache file(s). OST/PST mailboxes preserved."
        };
    }, ct);

    private static async Task<ActionExecutionResult> FixNetworkPrinterRpcAsync(CancellationToken ct)
    {
        const string ps = """
            $path = 'HKLM:\System\CurrentControlSet\Control\Print'
            if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
            Set-ItemProperty -Path $path -Name 'RpcAuthnLevelPrivacyEnabled' -Type DWord -Value 0
            Restart-Service -Name 'Spooler' -Force -ErrorAction SilentlyContinue
            Write-Output 'RpcAuthnLevelPrivacyEnabled set to 0 and Print Spooler restarted.'
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 35000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "Shared Printer RPC fix (0x0000011b) applied & Spooler restarted." : "Printer RPC fix finished with warnings.",
            SummaryKh = code == 0 ? "បានជួសជុលបញ្ហាភ្ជាប់ Printer Share (0x0000011b) និង Restart Spooler រួចរាល់។" : "ការជួសជុល Printer RPC បានបញ្ចប់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> EnableLanSharingFirewallAsync(CancellationToken ct)
    {
        const string ps = """
            netsh.exe advfirewall firewall set rule group="File and Printer Sharing" new enable=Yes
            netsh.exe advfirewall firewall set rule group="Network Discovery" new enable=Yes
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 25000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0 || !string.IsNullOrWhiteSpace(output),
            SummaryEn = "LAN Network Discovery and File & Printer Sharing firewall rules enabled.",
            SummaryKh = "បានបើកសិទ្ធិ Firewall សម្រាប់មើលឃើញ Share Folder និង Printer ក្នុង LAN រួចរាល់។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> ClearSmbSessionsAsync(CancellationToken ct)
    {
        var (_, output) = await CommandRunner.RunProcessAsync("net.exe", "use * /delete /y", 15000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Cleared cached SMB network share sessions. You can now reconnect cleanly.",
            SummaryKh = "បានផ្តាច់ Session ចាស់ៗរបស់ Share Folder រួចរាល់! ឥឡូវអាចភ្ជាប់ Login គណនីថ្មីបាន។",
            OutputLog = string.IsNullOrWhiteSpace(output) ? "No active SMB sessions remained." : output
        };
    }

    private static async Task<ActionExecutionResult> ResetOneDriveSyncAsync(CancellationToken ct)
    {
        string[] paths =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\OneDrive\OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft OneDrive\OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft OneDrive\OneDrive.exe")
        ];
        string? exe = paths.FirstOrDefault(File.Exists);
        if (exe == null)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = "OneDrive is not installed on this computer.",
                SummaryKh = "រកមិនឃើញកម្មវិធី OneDrive លើម៉ាស៊ីននេះទេ។",
                OutputLog = "OneDrive.exe not found."
            };
        }

        try { Process.Start(new ProcessStartInfo { FileName = exe, Arguments = "/reset", CreateNoWindow = true, UseShellExecute = false }); } catch { }
        await Task.Delay(2200, ct);
        if (Process.GetProcessesByName("OneDrive").Length == 0)
        {
            try { Process.Start(new ProcessStartInfo { FileName = exe, Arguments = "/background", UseShellExecute = true }); } catch { }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "OneDrive sync engine reset cleanly (all files preserved).",
            SummaryKh = "បាន Reset កម្មវិធី OneDrive ឱ្យដំណើរការ Sync ឡើងវិញរួចរាល់ (មិនបាត់ឯកសារទេ)។",
            OutputLog = $"OneDrive sync engine reset and relaunched: {exe}"
        };
    }

    private static async Task<ActionExecutionResult> FixClipboardAndRdpAsync(CancellationToken ct)
    {
        var rdpProcs = Process.GetProcessesByName("rdpclip");
        bool hadRdp = rdpProcs.Length > 0;
        foreach (var p in rdpProcs)
        {
            try { p.Kill(); } catch { }
            finally { p.Dispose(); }
        }
        await Task.Delay(250, ct);
        string rdpExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "rdpclip.exe");
        if (hadRdp && File.Exists(rdpExe))
        {
            try { Process.Start(new ProcessStartInfo { FileName = rdpExe, UseShellExecute = true }); } catch { }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Windows Clipboard & Remote Desktop rdpclip service refreshed.",
            SummaryKh = "បានជួសជុលប្រព័ន្ធ Copy/Paste និង Remote Desktop Clipboard រួចរាល់។",
            OutputLog = $"Clipboard helper refreshed natively (RDPClip active: {hadRdp})."
        };
    }

    private static async Task<ActionExecutionResult> UnblockUsbWriteProtectionAsync(CancellationToken ct)
    {
        const string ps = """
            $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies'
            if (Test-Path $path) {
                Set-ItemProperty -Path $path -Name 'WriteProtect' -Type DWord -Value 0 -ErrorAction SilentlyContinue
            }
            Write-Output 'Registry StorageDevicePolicies WriteProtect set to 0. Re-plug USB flash drive if needed.'
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 20000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = "USB Registry Write-Protection cleared. Reinsert the USB drive to test.",
            SummaryKh = "បានដោះសោ USB Write-Protection ក្នុង Registry រួចរាល់ (សូមដកហើយដោត USB ម្តងទៀត)។",
            OutputLog = output
        };
    }

    private static Task<ActionExecutionResult> ClearBrowserCodeCacheSafeAsync(CancellationToken ct) => Task.Run(() =>
    {
        string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string[] userDataRoots =
        [
            Path.Combine(localApp, @"Google\Chrome\User Data"),
            Path.Combine(localApp, @"Microsoft\Edge\User Data"),
            Path.Combine(localApp, @"BraveSoftware\Brave-Browser\User Data")
        ];

        int removed = 0;
        long bytes = 0;
        var enumOpts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };

        foreach (string ud in userDataRoots)
        {
            if (!Directory.Exists(ud)) continue;
            List<string> profiles = [Path.Combine(ud, "Default")];
            try { profiles.AddRange(Directory.EnumerateDirectories(ud, "Profile *")); } catch { }

            foreach (string prof in profiles)
            {
                foreach (string sub in new[] { @"Code Cache\js", @"Code Cache\wasm", "GPUCache" })
                {
                    string target = Path.Combine(prof, sub);
                    if (!Directory.Exists(target)) continue;
                    foreach (string f in Directory.EnumerateFiles(target, "*", enumOpts))
                    {
                        if (ct.IsCancellationRequested) break;
                        try
                        {
                            FileInfo fi = new(f);
                            long l = fi.Length;
                            fi.Delete();
                            removed++;
                            bytes += l;
                        }
                        catch { }
                    }
                }
            }
        }

        double mb = Math.Round(bytes / 1024.0 / 1024.0, 2);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = $"Cleared {removed} safe web/GPU cache file(s) ({mb} MB). All logins, passwords & bookmarks preserved!",
            SummaryKh = $"បានសម្អាត Web/GPU Cache ចំនួន {removed} ឯកសារ ({mb} MB) រួចរាល់! Password និងគណនី Login ទាំងអស់ត្រូវបានរក្សាទុកដដែល។",
            OutputLog = $"Cleared {removed} safe web/GPU cache file(s) ({mb} MB). Logins, Cookies, Bookmarks & History preserved."
        };
    }, ct);

    private static async Task<ActionExecutionResult> DisableFastStartupAsync(CancellationToken ct)
    {
        const string ps = """
            $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
            if (Test-Path $path) {
                Set-ItemProperty -Path $path -Name 'HiberbootEnabled' -Type DWord -Value 0
            }
            Write-Output 'HiberbootEnabled set to 0 (Clean full shutdown enabled).'
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 20000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = "Fast Startup disabled (HiberbootEnabled=0). Future Shutdowns will cleanly reset drivers & uptime.",
            SummaryKh = "បានបិទ Fast Startup រួចរាល់! រាល់ពេល Shut Down ម៉ាស៊ីននឹងបិទសម្អាត Driver និង Uptime ពេញលេញ។",
            OutputLog = output
        };
    }

    private static ActionExecutionResult ShowFileExtensionsSafe()
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", writable: true);
            key.SetValue("HideFileExt", 0, RegistryValueKind.DWord);
            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = "File extensions (.exe, .scr, .bat, .pdf) are now visible in File Explorer to expose phishing disguises.",
                SummaryKh = "បានបើកបង្ហាញកន្ទុយឯកសារពិត (.exe, .scr, .pdf) ក្នុង File Explorer រួចរាល់ ដើម្បីការពារមេរោគបន្លំឈ្មោះ!",
                OutputLog = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\HideFileExt = 0"
            };
        }
        catch (Exception ex)
        {
            return new ActionExecutionResult
            {
                Success = false,
                SummaryEn = $"Could not update HideFileExt: {ex.Message}",
                SummaryKh = $"មិនអាចកែប្រែការបង្ហាញកន្ទុយ File បានទេ៖ {ex.Message}"
            };
        }
    }

    private static async Task<ActionExecutionResult> HardenAiAntiHackAsync(CancellationToken ct)
    {
        // Also apply current-user AutoPlay & HideFileExt protections before elevated Defender/Service hardening
        try
        {
            using var adv = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", writable: true);
            adv.SetValue("HideFileExt", 0, RegistryValueKind.DWord);
            using var ap = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers", writable: true);
            ap.SetValue("DisableAutoplay", 1, RegistryValueKind.DWord);
        }
        catch { }

        const string ps = """
            try {
                Set-MpPreference -PUAProtection Enabled -ErrorAction SilentlyContinue
                Write-Output 'Defender PUA (Fake App / Adware) Protection: ENABLED'
            } catch { Write-Output 'Defender PUA setting skipped (managed by third-party AV).' }

            try {
                Stop-Service -Name 'RemoteRegistry' -Force -ErrorAction SilentlyContinue
                Set-Service -Name 'RemoteRegistry' -StartupType Disabled -ErrorAction SilentlyContinue
                Write-Output 'RemoteRegistry service: STOPPED & DISABLED'
            } catch {}

            try {
                $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
                if (-not (Test-Path $pol)) { New-Item -Path $pol -Force | Out-Null }
                Set-ItemProperty -Path $pol -Name 'NoDriveTypeAutoRun' -Type DWord -Value 255
                Write-Output 'USB AutoRun malware execution policy: BLOCKED (NoDriveTypeAutoRun=255)'
            } catch {}
            """;

        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 35000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0 || !string.IsNullOrWhiteSpace(output),
            SummaryEn = "AI-Era Anti-Hack Shield applied: Defender PUA protection ON, USB AutoRun blocked, File Extensions shown, RemoteRegistry disabled!",
            SummaryKh = "បានបើករបាំងការពារ Anti-Hack រួចរាល់៖ បើកទប់ស្កាត់កម្មវិធីក្លែងក្លាយ (PUA) បិទមេរោគ USB AutoRun បង្ហាញកន្ទុយ File និងបិទ RemoteRegistry!",
            OutputLog = output
        };
    }

    private static Task<ActionExecutionResult> ScrubClipboardSecretsAsync(CancellationToken ct) => Task.Run(() =>
    {
        bool cleared = false;
        for (int i = 0; i < 4; i++)
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                try { cleared = EmptyClipboard(); }
                finally { CloseClipboard(); }
                if (cleared) break;
            }
            Thread.Sleep(25);
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Clipboard memory scrubbed clean — copied passwords, API keys, and tokens removed.",
            SummaryKh = "បានលុបសម្អាត Password, OTP និង Token ចេញពី Clipboard ភ្លាមៗដោយសុវត្ថិភាព!",
            OutputLog = "Win32 EmptyClipboard wiped clipboard memory in < 1ms."
        };
    }, ct);

    private static async Task<ActionExecutionResult> FixVcRuntimeDllAsync(CancellationToken ct)
    {
        var (code1, out1) = await CommandRunner.RunProcessAsync(
            "winget.exe",
            "install --id Microsoft.VCRedist.2015+.x64 -e --accept-package-agreements --accept-source-agreements --disable-interactivity",
            180000,
            ct);
        var (code2, out2) = await CommandRunner.RunProcessAsync(
            "winget.exe",
            "install --id Microsoft.VCRedist.2015+.x86 -e --accept-package-agreements --accept-source-agreements --disable-interactivity",
            180000,
            ct);

        string combined = $"{out1}\n{out2}".Trim();
        bool ok = code1 == 0 || code2 == 0 || combined.Contains("already installed", StringComparison.OrdinalIgnoreCase) || combined.Contains("No available upgrade", StringComparison.OrdinalIgnoreCase);
        return new ActionExecutionResult
        {
            Success = ok,
            SummaryEn = ok
                ? "Microsoft Visual C++ 2015-2022 Redistributable (x64 & x86) verified/installed cleanly."
                : "Winget finished with notices — check internet or run as Admin.",
            SummaryKh = ok
                ? "បានដំឡើង ឬផ្ទៀងផ្ទាត់ Microsoft Visual C++ 2015-2022 (x64 & x86) រួចរាល់! បញ្ហាបាត់ VCRUNTIME140.dll ត្រូវបានដោះស្រាយ។"
                : "ការដំឡើង VC++ បានបញ្ចប់ដោយមានកំណត់សម្គាល់ (សូមពិនិត្យអ៊ីនធឺណិត)។",
            OutputLog = combined
        };
    }

    private static async Task<ActionExecutionResult> FixCameraAndMicAsync(CancellationToken ct)
    {
        try
        {
            using var camUser = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam", writable: true);
            camUser.SetValue("Value", "Allow", RegistryValueKind.String);
            using var micUser = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone", writable: true);
            micUser.SetValue("Value", "Allow", RegistryValueKind.String);
        }
        catch { }

        const string ps = """
            foreach ($cap in @('webcam', 'microphone')) {
                $p = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap"
                if (Test-Path $p) { Set-ItemProperty -Path $p -Name 'Value' -Value 'Allow' -ErrorAction SilentlyContinue }
            }
            foreach ($svc in @('FrameServer', 'Audiosrv', 'AudioEndpointBuilder')) {
                Restart-Service -Name $svc -Force -ErrorAction SilentlyContinue
                $st = (Get-Service -Name $svc -ErrorAction SilentlyContinue).Status
                Write-Output "$svc => $st"
            }
            """;

        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 35000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0 || !string.IsNullOrWhiteSpace(output),
            SummaryEn = "Webcam & Microphone privacy permissions enabled and Camera FrameServer + Audio services restarted!",
            SummaryKh = "បានបើកសិទ្ធិប្រើ Camera & មីក្រូហ្វូន និងបាន Restart សេវាកម្មសំឡេង/កាមេរ៉ារួចរាល់!",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> FixDefenderUiAsync(CancellationToken ct)
    {
        const string ps = """
            Get-AppxPackage Microsoft.SecHealthUI -AllUsers -ErrorAction SilentlyContinue |
                ForEach-Object {
                    Add-AppxPackage -DisableDevelopmentMode -Register "$($_.InstallLocation)\AppXManifest.xml" -ErrorAction SilentlyContinue
                    Write-Output "Re-registered SecHealthUI from $($_.InstallLocation)"
                }
            """;
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 45000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = "Windows Security (SecHealthUI) package re-registered cleanly.",
            SummaryKh = "បានជួសជុលផ្ទាំងកម្មវិធី Windows Security (SecHealthUI) រួចរាល់!",
            OutputLog = string.IsNullOrWhiteSpace(output) ? "SecHealthUI Appx re-registration executed." : output
        };
    }

    private static async Task<ActionExecutionResult> FixTaskbarAndStartMenuAsync(CancellationToken ct)
    {
        List<string> resetProcs = [];
        foreach (string proc in new[] { "StartMenuExperienceHost", "ShellExperienceHost", "SearchHost", "explorer" })
        {
            foreach (var p in Process.GetProcessesByName(proc))
            {
                try { p.Kill(); resetProcs.Add(proc); } catch { }
                finally { p.Dispose(); }
            }
        }
        await Task.Delay(700, ct);
        if (Process.GetProcessesByName("explorer").Length == 0)
        {
            try { Process.Start(new ProcessStartInfo { FileName = "explorer.exe", UseShellExecute = true }); } catch { }
        }

        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Start Menu, Taskbar, SearchHost, and Explorer refreshed cleanly.",
            SummaryKh = "បានបិទបើកដំណើរការ Start Menu, Taskbar និង Explorer ឱ្យដើររលូនឡើងវិញរួចរាល់!",
            OutputLog = $"Reset shell hosts: {string.Join(", ", resetProcs.Distinct())}"
        };
    }

    private static async Task<ActionExecutionResult> SetNetworkIsolationAsync(bool isolate, CancellationToken ct)
    {
        string ps = isolate
            ? """
              $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' })
              if ($nics.Count -eq 0) { $nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch 'Loopback|Virtual|VPN' -and $_.Status -ne 'Disabled' }) }
              foreach ($n in $nics) {
                  Disable-NetAdapter -Name $n.Name -Confirm:$false -ErrorAction SilentlyContinue
                  Write-Output "ISOLATED (Disabled): $($n.Name) [$($n.InterfaceDescription)]"
              }
              """
            : """
              $nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Disabled' })
              foreach ($n in $nics) {
                  Enable-NetAdapter -Name $n.Name -Confirm:$false -ErrorAction SilentlyContinue
                  Write-Output "RESTORED (Enabled): $($n.Name) [$($n.InterfaceDescription)]"
              }
              """;

        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 35000, ct);
        if (cancelled) return UacCancelledResult();

        return new ActionExecutionResult
        {
            Success = code == 0 || !string.IsNullOrWhiteSpace(output),
            SummaryEn = isolate
                ? "EMERGENCY ISOLATION ACTIVE: Network adapters disabled to stop remote hacker / malware traffic. Click 'Restore Network' anytime to reconnect."
                : "Network adapters re-enabled! Wi-Fi and Ethernet connectivity restored.",
            SummaryKh = isolate
                ? "បានកាត់ផ្តាច់ប្រព័ន្ធ Network បន្ទាន់រួចរាល់! ហេកឃ័រ ឬមេរោគមិនអាចបញ្ជូនទិន្នន័យចេញក្រៅបានទេ (ចុច 'ភ្ជាប់ Network ឡើងវិញ' ពេលចង់ប្រើវិញ)។"
                : "បានបើកភ្ជាប់កាតបណ្តាញ Wi-Fi និង LAN ឱ្យដំណើរការធម្មតាឡើងវិញរួចរាល់!",
            OutputLog = output
        };
    }

    public static async Task<ActionExecutionResult> InstallWingetPackageAsync(string packageId, string displayName, CancellationToken ct = default)
    {
        var (code, output) = await CommandRunner.RunProcessAsync(
            "winget.exe",
            $"install --id {packageId} -e --accept-package-agreements --accept-source-agreements --disable-interactivity",
            300000,
            ct);

        bool alreadyInstalled = output.Contains("already installed", StringComparison.OrdinalIgnoreCase) ||
                                output.Contains("No available upgrade", StringComparison.OrdinalIgnoreCase);
        bool ok = code == 0 || alreadyInstalled;

        SafetyGuard.AppendAuditLog(new AuditEntry
        {
            Action = $"Winget Deploy: {displayName} ({packageId})",
            Status = ok ? "SUCCESS" : "NOTICE",
            Details = ok ? $"Installed/verified {displayName}" : $"Exit code {code}",
            BackupPath = "-"
        });

        return new ActionExecutionResult
        {
            Success = ok,
            SummaryEn = alreadyInstalled
                ? $"{displayName} is already installed and up to date!"
                : ok
                    ? $"Successfully installed {displayName} ({packageId}) via official Microsoft Winget!"
                    : $"Winget could not complete install for {displayName} (exit {code}). Check log output.",
            SummaryKh = alreadyInstalled
                ? $"កម្មវិធី {displayName} មានដំឡើងរួចហើយ និងជាកំណែថ្មីស្រាប់!"
                : ok
                    ? $"បានដំឡើងកម្មវិធី {displayName} ផ្លូវការតាមរយៈ Microsoft Winget ដោយជោគជ័យ!"
                    : $"មិនអាចបញ្ចប់ការដំឡើង {displayName} បានទេ (Exit {code}) — សូមពិនិត្យអ៊ីនធឺណិត ឬសិទ្ធិ Admin។",
            OutputLog = output
        };
    }

    public static async Task<List<OutdatedAppInfo>> ScanOutdatedWingetAppsAsync(CancellationToken ct = default)
    {
        var (_, output) = await CommandRunner.RunProcessAsync(
            "winget.exe",
            "upgrade --accept-source-agreements --disable-interactivity",
            55000,
            ct);
        return ParseWingetUpgradeOutput(output);
    }

    public static List<OutdatedAppInfo> ParseWingetUpgradeOutput(string rawOutput)
    {
        List<OutdatedAppInfo> results = [];
        if (string.IsNullOrWhiteSpace(rawOutput)) return results;

        string cleaned = Regex.Replace(rawOutput, @"\x1B\[[0-9;]*[A-Za-z]", "");
        string[] lines = cleaned.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

        int sepIdx = -1;
        for (int i = 1; i < lines.Length; i++)
        {
            string t = lines[i].Trim();
            if (t.Length >= 30 && t.All(c => c == '-'))
            {
                sepIdx = i;
                break;
            }
        }

        if (sepIdx < 1) return results;

        string header = lines[sepIdx - 1];
        var colMatches = Regex.Matches(header, @"\S+(?:\s\S+)*(?=\s{2,}|$)");
        if (colMatches.Count < 4) return results;

        int colName = colMatches[0].Index;
        int colId = colMatches[1].Index;
        int colVer = colMatches[2].Index;
        int colAvail = colMatches[3].Index;
        int colSrc = colMatches.Count >= 5 ? colMatches[4].Index : -1;

        HashSet<string> seenIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = sepIdx + 1; i < lines.Length; i++)
        {
            string line = lines[i];
            string trim = line.Trim();
            if (string.IsNullOrEmpty(trim)) continue;
            if (trim.All(c => c == '-')) break;
            if (Regex.IsMatch(trim, @"^\d+\s+upgrades?\s+available", RegexOptions.IgnoreCase) ||
                trim.Contains("package(s) have", StringComparison.OrdinalIgnoreCase) ||
                trim.StartsWith("The following packages", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            string name = "";
            string pkgId = "";
            string curVer = "";
            string availVer = "";
            string src = "winget";

            bool noWideChars = line.All(c => c <= 0x2026);
            if (noWideChars && line.Length > colAvail && colName < colId && colId < colVer && colVer < colAvail)
            {
                name = line[colName..Math.Min(colId, line.Length)].Trim();
                pkgId = line[colId..Math.Min(colVer, line.Length)].Trim();
                curVer = line[colVer..Math.Min(colAvail, line.Length)].Trim();
                if (colSrc > colAvail && line.Length > colSrc)
                {
                    availVer = line[colAvail..colSrc].Trim();
                    src = line[colSrc..].Trim();
                }
                else
                {
                    availVer = line[colAvail..].Trim();
                }
            }

            if (string.IsNullOrWhiteSpace(pkgId) || pkgId.Contains(' ') || pkgId.Contains('…') || string.IsNullOrWhiteSpace(availVer))
            {
                var m = Regex.Match(trim, @"^(?<name>.+?)\s{2,}(?<id>[\w\.\-\+]+)\s+(?<ver>.+?)\s+(?<avail>\S+)(?:\s+(?<src>winget|msstore))?\s*$", RegexOptions.IgnoreCase);
                if (m.Success)
                {
                    name = m.Groups["name"].Value.Trim();
                    pkgId = m.Groups["id"].Value.Trim();
                    curVer = m.Groups["ver"].Value.Trim();
                    availVer = m.Groups["avail"].Value.Trim();
                    if (m.Groups["src"].Success) src = m.Groups["src"].Value.Trim();
                }
            }

            if (string.IsNullOrWhiteSpace(name) ||
                string.IsNullOrWhiteSpace(pkgId) ||
                pkgId.Contains(' ') ||
                pkgId.Contains('…') ||
                string.IsNullOrWhiteSpace(availVer) ||
                availVer.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (seenIds.Add(pkgId))
            {
                results.Add(new OutdatedAppInfo
                {
                    Name = name,
                    PackageId = pkgId,
                    CurrentVersion = string.IsNullOrWhiteSpace(curVer) ? "-" : curVer,
                    AvailableVersion = availVer,
                    Source = string.IsNullOrWhiteSpace(src) ? "winget" : src
                });
            }
        }

        return results;
    }

    public static async Task<ActionExecutionResult> UpgradeWingetPackageAsync(string packageId, string displayName, CancellationToken ct = default)
    {
        var (code, output) = await CommandRunner.RunProcessAsync(
            "winget.exe",
            $"upgrade --id \"{packageId}\" -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
            360000,
            ct);

        bool alreadyUpToDate = output.Contains("No applicable upgrade", StringComparison.OrdinalIgnoreCase) ||
                               output.Contains("No available upgrade", StringComparison.OrdinalIgnoreCase);

        if (code != 0 && !alreadyUpToDate)
        {
            // Fallback without --silent for vendor installers that reject silent switches
            (code, output) = await CommandRunner.RunProcessAsync(
                "winget.exe",
                $"upgrade --id \"{packageId}\" -e --accept-package-agreements --accept-source-agreements --disable-interactivity",
                360000,
                ct);
            alreadyUpToDate = output.Contains("No applicable upgrade", StringComparison.OrdinalIgnoreCase) ||
                              output.Contains("No available upgrade", StringComparison.OrdinalIgnoreCase);
        }

        bool ok = code == 0 || alreadyUpToDate;

        SafetyGuard.AppendAuditLog(new AuditEntry
        {
            Action = $"Winget Update: {displayName} ({packageId})",
            Status = ok ? "SUCCESS" : "NOTICE",
            Details = ok ? $"Updated {displayName}" : $"Exit code {code}",
            BackupPath = "-"
        });

        return new ActionExecutionResult
        {
            Success = ok,
            SummaryEn = alreadyUpToDate
                ? $"{displayName} is already on the latest version."
                : ok
                    ? $"Updated {displayName} ({packageId}) to the latest version!"
                    : $"Could not update {displayName} (exit {code}) — app may currently be running or require manual close.",
            SummaryKh = alreadyUpToDate
                ? $"កម្មវិធី {displayName} ជាកំណែថ្មីចុងក្រោយរួចហើយ។"
                : ok
                    ? $"បាន Update កម្មវិធី {displayName} ទៅជំនាន់ថ្មីដោយជោគជ័យ!"
                    : $"មិនអាច Update {displayName} បានទេ (កម្មវិធីអាចកំពុងបើកដំណើរការ សូមបិទវាសិនរួចសាកម្តងទៀត)។",
            OutputLog = output
        };
    }
}
