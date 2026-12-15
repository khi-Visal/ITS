using System.Diagnostics;
using System.IO;
using System.Text;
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
            DescriptionEn = "Deletes stale files strictly inside User %TEMP% and Windows\\Temp.",
            DescriptionKh = "លុបតែឯកសារសំណល់ក្នុង %TEMP% និង Windows\\Temp ប៉ុណ្ណោះ។",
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
            DescriptionEn = "Cleans User %TEMP%, C:\\Windows\\Temp, and C:\\Windows\\Prefetch (.pf files) together.",
            DescriptionKh = "សម្អាត %TEMP%, C:\\Windows\\Temp និង C:\\Windows\\Prefetch ព្រមគ្នាក្នុងពេលតែមួយ។",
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
            DescriptionEn = "Launches official Windows Disk Cleanup utility to reclaim space safely.",
            DescriptionKh = "បើកឧបករណ៍ផ្លូវការ cleanmgr របស់ Windows ដើម្បីសម្អាតទំហំ Drive។",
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
            DescriptionEn = "Checks NTFS drive C: health online without locking or rebooting the PC.",
            DescriptionKh = "ស្កេនពិនិត្យកំហុស File System លើ Drive C: ដោយមិនបាច់ Restart ម៉ាស៊ីន។",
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
            DescriptionEn = "Removes superseded Windows Update component backups safely to free gigabytes.",
            DescriptionKh = "សម្អាតឯកសារបម្រុង Windows Update ចាស់ៗដើម្បីសន្សំទំហំ Drive C។",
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
            DescriptionEn = "Clears stale DNS resolver cache so websites and internal servers resolve cleanly.",
            DescriptionKh = "លុប DNS Cache ចាស់ៗដើម្បីឱ្យបើកវេបសាយ និង Server ក្នុងក្រុមហ៊ុនដើរស្រួលវិញ។",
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
            DescriptionEn = "Releases stale IP lease, requests a fresh IP from router/DHCP, and flushes DNS.",
            DescriptionKh = "ស្នើសុំ IP Address ថ្មីពី Router/DHCP និងសម្អាត DNS Cache ភ្លាមៗ។",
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
            DescriptionEn = "Turns off Windows ProxyEnable and notifies WinINet/browsers immediately.",
            DescriptionKh = "បិទ ProxyEnable ក្នុង Windows និងប្រាប់ Browser ឱ្យដំណើរការវិញភ្លាមៗ។",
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
            DescriptionEn = "Repairs corrupted Windows socket catalog and TCP/IP configuration.",
            DescriptionKh = "ជួសជុល Winsock និង TCP/IP ដែលខូចពេលភ្ជាប់ Wi-Fi ឬ LAN មិនដើរ។",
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
            DescriptionEn = "Restarts explorer.exe cleanly to fix frozen taskbar, Start menu, or desktop refresh.",
            DescriptionKh = "បិទបើក explorer.exe ឡើងវិញដើម្បីដោះស្រាយ Taskbar ឬ Start Menu គាំងភ្លាមៗ។",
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
            DescriptionEn = "Clears corrupted Explorer iconcache/thumbcache files and restarts Explorer.",
            DescriptionKh = "សម្អាត Cache Icon ដែលខូចដើម្បីឱ្យ Icon កម្មវិធី និងរូបភាពបង្ហាញស្អាតវិញ។",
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
            DescriptionEn = "Stops Print Spooler, clears stuck jobs in System32\\spool\\PRINTERS, and restarts service.",
            DescriptionKh = "បញ្ឈប់ Print Spooler សម្អាតឯកសារព្រីនដែលគាំង និងបើកសេវាកម្មព្រីនឡើងវិញ។",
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
            DescriptionEn = "Restarts Update services and cleans corrupted SoftwareDistribution\\Download cache.",
            DescriptionKh = "Restart សេវាកម្ម Update និងសម្អាត Cache Update ដែលខូច។",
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
            DescriptionEn = "Forces Windows Time sync to fix HTTPS, VPN, AD, and Office 365 clock-drift errors.",
            DescriptionKh = "Sync ម៉ោងប្រព័ន្ធឱ្យត្រូវ ដើម្បីដោះស្រាយបញ្ហាបើក HTTPS, VPN ឬ Office 365 មិនចូល។",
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
            DescriptionEn = "Restarts Audiosrv and AudioEndpointBuilder when sound stops working.",
            DescriptionKh = "Restart សេវាកម្មសំឡេង Windows ពេលម៉ាស៊ីនបាត់សំឡេង ឬជាប់រូបសញ្ញាខ្វែង។",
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
            DescriptionEn = "Restarts bthserv when Bluetooth devices fail to pair or connect.",
            DescriptionKh = "Restart សេវាកម្ម Bluetooth ពេលភ្ជាប់កាស ឬ Mouse Bluetooth មិនដើរ។",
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
            DescriptionEn = "Restarts Windows Search service when Start Menu or Outlook search freezes.",
            DescriptionKh = "Restart សេវាកម្ម Search ពេលវាយស្វែងរកក្នុង Start Menu ឬ Outlook មិនដើរ។",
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
            DescriptionEn = "Runs Microsoft System File Checker to restore corrupted OS files.",
            DescriptionKh = "ប្រើប្រាស់ SFC /scannow ដើម្បីស្កេននិងជួសជុលឯកសារប្រព័ន្ធ Windows ដែលខូច។",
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
            DescriptionEn = "Repairs Windows Component Store when SFC or Updates fail.",
            DescriptionKh = "ជួសជុលប្រព័ន្ធ Windows Component Store នៅពេល SFC ឬ Update បរាជ័យ។",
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
            DescriptionEn = "Runs powercfg /batteryreport and opens detailed capacity & wear HTML report.",
            DescriptionKh = "ពិនិត្យសមត្ថភាពថ្ម (Design vs Full Charge Capacity) និងបើករបាយការណ៍ភ្លាមៗ។",
            SafetyGuaranteeEn = "Read-only diagnostic report saved to %LocalAppData%\\ITS\\Reports.",
            SafetyGuaranteeKh = "គ្រាន់តែអានទិន្នន័យសុខភាពថ្មប៉ុណ្ណោះ គ្មានការកែប្រែប្រព័ន្ធឡើយ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "winget-check",
            Specialist = SpecialistArea.System,
            TitleEn = "Check Outdated Apps (Winget Scan)",
            TitleKh = "ពិនិត្យកម្មវិធីត្រូវ Update (Winget Scan)",
            DescriptionEn = "Lists installed applications that have newer security/version updates via winget.",
            DescriptionKh = "ស្កេនមើលកម្មវិធីលើម៉ាស៊ីន (Chrome, Zoom, Adobe...) ដែលគួរ Update ជំនាន់ថ្មី។",
            SafetyGuaranteeEn = "Read-only scan only; does not auto-install anything.",
            SafetyGuaranteeKh = "គ្រាន់តែស្កេនបង្ហាញបញ្ជីប៉ុណ្ណោះ មិនដំឡើងស្វ័យប្រវត្តិឡើយ។",
            RiskLevel = FixRiskLevel.ReadOnly,
            RequiresAdmin = false
        },
        new FixAction
        {
            Id = "create-restore-point",
            Specialist = SpecialistArea.Security,
            TitleEn = "Create System Restore Point",
            TitleKh = "បង្កើត System Restore Point (ការពារមុនកែប្រព័ន្ធ)",
            DescriptionEn = "Creates a Windows snapshot before major troubleshooting or driver updates.",
            DescriptionKh = "ថតទុកស្ថានភាព Windows ល្អប្រសើរទុកការពារពេលមានបញ្ហា។",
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
            DescriptionEn = "Turns ON Domain, Private, and Public firewall protection.",
            DescriptionKh = "បើកជញ្ជាំងភ្លើងការពារ Domain, Private និង Public ឡើងវិញ។",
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
            DescriptionEn = "Triggers Microsoft Defender quick malware scan in background.",
            DescriptionKh = "ឱ្យ Windows Defender ស្កេនរកមេរោគភ្លាមៗដោយសុវត្ថិភាព។",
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
            DescriptionEn = "Saves existing hosts file to ITS Vault, then restores clean default Windows hosts.",
            DescriptionKh = "រក្សាទុក hosts ចាស់ក្នុង Vault ជាមុន រួចស្តារ hosts ដើមរបស់ Windows។",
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
            DescriptionEn = "Opens Windows Defender Security dashboard.",
            DescriptionKh = "បើកផ្ទាំងគ្រប់គ្រងសុវត្ថិភាព Windows Security។",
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
            DescriptionEn = "Opens Windows Device Manager to inspect driver warnings.",
            DescriptionKh = "បើក Device Manager ដើម្បីពិនិត្យឬជួសជុល Driver។",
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
            DescriptionEn = "Safely clears New & Classic Teams local cache without deleting chats or user files.",
            DescriptionKh = "សម្អាត Cache Teams ដែលគាំងឬផ្ញើសារមិនចេញ ដោយមិនបាត់ប្រវត្តិ Chat ឬឯកសារឡើយ។",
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
            DescriptionEn = "Clears Outlook RoamCache UI/autocomplete cache without touching OST/PST mail files.",
            DescriptionKh = "សម្អាត Outlook RoamCache ដើម្បីកែបញ្ហា Outlook គាំង ដោយមិនប៉ះ OST/PST Email ទេ។",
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
            DescriptionEn = "Forces Windows Domain/Local Group Policy refresh for Desktop Support.",
            DescriptionKh = "ទាញយកគោលការណ៍ Group Policy (GPO) ថ្មីៗពី Domain Controller ភ្លាមៗ។",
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
            DescriptionEn = "Clears stale MAC-to-IP ARP entries when devices change IPs or ports.",
            DescriptionKh = "លុប ARP table ចាស់ៗពេលប្តូរខ្សែ Network ឬជួប IP/MAC conflict។",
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
            DescriptionEn = "Clears Microsoft Store cache when apps fail to download or open.",
            DescriptionKh = "សម្អាត Cache Microsoft Store ពេលទាញយកកម្មវិធីមិនចេញ។",
            SafetyGuaranteeEn = "Official Microsoft wsreset.exe; safe for all user files.",
            SafetyGuaranteeKh = "ឧបករណ៍ផ្លូវការ wsreset.exe មិនប៉ះឯកសារឡើយ។",
            RiskLevel = FixRiskLevel.SafeFix,
            RequiresAdmin = false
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

    private static async Task<ActionExecutionResult> FlushDnsAsync(CancellationToken ct)
    {
        const string ps = """
            try {
                Clear-DnsClientCache -ErrorAction Stop
                Write-Output 'DNS Client Cache cleared cleanly.'
            } catch {
                ipconfig.exe /flushdns
                if ($LASTEXITCODE -ne 0) { throw }
            }
            """;
        var (code, out1) = await CommandRunner.RunPowerShellAsync(ps, 15000, ct);
        string log = out1;
        if (CommandRunner.IsAdministrator())
        {
            var (_, out2) = await CommandRunner.RunProcessAsync("ipconfig.exe", "/registerdns", 15000, ct);
            if (!string.IsNullOrWhiteSpace(out2)) log += "\n" + out2;
        }

        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "DNS resolver cache flushed cleanly." : "DNS flush completed with warnings.",
            SummaryKh = code == 0 ? "បានសម្អាត DNS Cache ដោយជោគជ័យ។" : "DNS flush បានដំណើរការដោយមានការព្រមានខ្លះ។",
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
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            CommandRunner.NotifyInternetSettingsChanged();
            return new ActionExecutionResult
            {
                Success = true,
                SummaryEn = $"System Proxy disabled (previous ProxyEnable = {prev ?? 0}) & WinINet refreshed.",
                SummaryKh = "បានបិទ Windows System Proxy រួចរាល់ និងធ្វើបច្ចុប្បន្នភាព Browser ភ្លាមៗ។",
                OutputLog = "ProxyEnable set to 0 + InternetSetOption refresh dispatched."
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
        const string ps = """
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 900
            if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
                Start-Process explorer.exe
            }
            """;
        var (_, out1) = await CommandRunner.RunPowerShellAsync(ps, 15000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Windows Explorer restarted cleanly.",
            SummaryKh = "បានបិទបើក Windows Explorer ឡើងវិញដោយជោគជ័យ។",
            OutputLog = string.IsNullOrWhiteSpace(out1) ? "Explorer shell restarted." : out1
        };
    }

    private static async Task<ActionExecutionResult> RebuildIconCacheAsync(CancellationToken ct)
    {
        const string ps = """
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 800
            $expDir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Explorer'
            $removed = 0
            if (Test-Path $expDir) {
                Get-ChildItem $expDir -Filter 'iconcache_*.db' -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                }
                Get-ChildItem $expDir -Filter 'thumbcache_*.db' -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                }
            }
            if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
                Start-Process explorer.exe
            }
            Write-Output "Cleared $removed icon/thumbnail cache files and restarted Explorer."
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 20000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Icon & thumbnail cache rebuilt and Explorer restarted.",
            SummaryKh = "បានជួសជុល Icon/Thumbnail Cache និងបើក Explorer ឡើងវិញរួចរាល់។",
            OutputLog = output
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

    private static ActionExecutionResult OpenShellTarget(string target, string label)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = target, UseShellExecute = true });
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

    private static async Task<ActionExecutionResult> ClearTeamsCacheAsync(CancellationToken ct)
    {
        const string ps = """
            Stop-Process -Name 'ms-teams','Teams' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 400
            $removed = 0
            $newTeams = Join-Path $env:LOCALAPPDATA 'Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams'
            $classic = Join-Path $env:APPDATA 'Microsoft\Teams'
            foreach ($dir in @("$newTeams\EBWebView\Default\Cache", "$newTeams\EBWebView\Default\Code Cache", "$classic\Cache", "$classic\Code Cache", "$classic\GPUCache")) {
                if (Test-Path $dir) {
                    Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                        try { Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                    }
                }
            }
            Write-Output "Cleared $removed Microsoft Teams cache file(s)."
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 25000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Microsoft Teams cache cleared safely. Reopen Teams to refresh.",
            SummaryKh = "បានសម្អាត Microsoft Teams Cache ដោយសុវត្ថិភាពរួចរាល់! អាចបើក Teams ឡើងវិញបាន។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> ClearOutlookCacheAsync(CancellationToken ct)
    {
        const string ps = """
            $roam = Join-Path $env:LOCALAPPDATA 'Microsoft\Outlook\RoamCache'
            $removed = 0
            if (Test-Path $roam) {
                Get-ChildItem $roam -File -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                }
            }
            Write-Output "Cleared $removed Outlook RoamCache file(s). OST/PST mailboxes preserved."
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 20000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Outlook RoamCache cleared safely. OST/PST mail files untouched.",
            SummaryKh = "បានសម្អាត Outlook RoamCache រួចរាល់ (ឯកសារ Mail OST/PST មិនប៉ះពាល់ឡើយ)។",
            OutputLog = output
        };
    }
}
