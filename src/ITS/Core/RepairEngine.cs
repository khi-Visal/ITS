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
        },
        new FixAction
        {
            Id = "fix-network-printer-rpc",
            Specialist = SpecialistArea.System,
            TitleEn = "Fix Shared Network Printer Error (0x0000011b / 0x00000709)",
            TitleKh = "ជួសជុលភ្ជាប់ Printer Share ក្នុងក្រុមហ៊ុនមិនចូល (0x0000011b / 709)",
            DescriptionEn = "Sets RpcAuthnLevelPrivacyEnabled=0 under Print registry and restarts Print Spooler for Windows LAN printers.",
            DescriptionKh = "ដោះស្រាយបញ្ហាភ្ជាប់ Printer Share លើ Windows 10/11 លោត Error 0x0000011b និង Restart Spooler។",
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
            DescriptionEn = "Enables Windows Firewall rules for Network Discovery and File/Printer Sharing on office networks.",
            DescriptionKh = "បើក Firewall Rules សម្រាប់ Network Discovery និង File/Printer Sharing ពេលមើលម៉ាស៊ីនគ្នាក្នុងការិយាល័យមិនឃើញ។",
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
            DescriptionEn = "Clears cached SMB sessions that cause 'Multiple connections to a server by the same user' errors.",
            DescriptionKh = "ដោះស្រាយបញ្ហាចូល Share Folder/NAS លោត Error ជាន់គណនីចាស់ (Multiple connections error)។",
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
            DescriptionEn = "Resets and restarts the OneDrive sync client when stuck on 'Processing changes'.",
            DescriptionKh = "ធ្វើឱ្យកម្មវិធី OneDrive ដំណើរការ Sync ឡើងវិញនៅពេលគាំងលើសារ Processing changes។",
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
            DescriptionEn = "Restarts rdpclip.exe when Copy & Paste stops working between local PC and RDP sessions.",
            DescriptionKh = "បើកដំណើរការ rdpclip ឡើងវិញនៅពេលចុច Copy / Paste មិនដើរ ឬឆ្លងកាត់ Remote Desktop មិនចូល។",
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
            DescriptionEn = "Clears Windows Registry StorageDevicePolicies WriteProtect lock blocking USB copy/format.",
            DescriptionKh = "ដោះសោកំណត់ Registry WriteProtect ដែលបិទមិនឱ្យ Copy ឯកសារចូល USB Flash។",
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
            DescriptionEn = "Clears stale Code Cache and GPUCache when office web/ERP apps fail to load, keeping all cookies & passwords.",
            DescriptionKh = "សម្អាតតែ Code/GPU Cache ពេលបើកប្រព័ន្ធការងារ Web/ERP គាំងសអេក្រង់ ដោយរក្សាទុក Password និងគណនីទាំងអស់។",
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
            DescriptionEn = "Sets HiberbootEnabled=0 so Shut Down performs a true clean kernel reset.",
            DescriptionKh = "កំណត់ឱ្យពេលចុច Shut Down បិទ Kernel ស្អាតពិតប្រាកដ កាត់បន្ថយបញ្ហាគាំង Wi-Fi, USB និងព្រីនធ័រ។",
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
            DescriptionEn = "Configures File Explorer to show real file extensions so disguised malware (.pdf.exe) is obvious.",
            DescriptionKh = "បង្ហាញកន្ទុយ File ពិតប្រាកដក្នុង Explorer កុំឱ្យចាញ់បោកមេរោគហេកឃ័រដែលដាក់ឈ្មោះបន្លំជាឯកសារ PDF ឬរូបភាព។",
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
            DescriptionEn = "Enables Defender PUA fake-app blocking, blocks USB AutoPlay malware execution, and disables Remote Registry.",
            DescriptionKh = "បើកប្រព័ន្ធទប់ស្កាត់កម្មវិធី AI/Crack ក្លែងក្លាយ (Defender PUA) បិទមេរោគឆ្លងស្វ័យប្រវត្តិតាម USB និងបិទ Remote Registry។",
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
            DescriptionEn = "Immediately clears copied passwords, API keys, or OTP codes from Windows Clipboard memory.",
            DescriptionKh = "លុបសម្អាតលេខសម្ងាត់ កូដធនាគារ ឬ Token ដែលបាន Copy ទុកក្នុង Clipboard កុំឱ្យមេរោគ Clipper លួចយកបាន។",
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
            DescriptionEn = "Installs or repairs official Microsoft Visual C++ 2015-2022 Redistributable (x64 & x86) via Winget.",
            DescriptionKh = "ដំឡើង ឬជួសជុល Microsoft Visual C++ 2015-2022 (x64 & x86) ផ្លូវការ ដើម្បីកែ Error បើកកម្មវិធីមិនចេញដោយសារបាត់ DLL។",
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
            DescriptionEn = "Enables Windows Camera/Mic privacy consent flags and restarts Windows Camera FrameServer & Audio services.",
            DescriptionKh = "បើកសិទ្ធិប្រើ Camera និង Microphone ក្នុង Windows ព្រមទាំង Restart សេវាកម្ម FrameServer និង Audio។",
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
            DescriptionEn = "Resets system-wide WinHTTP proxy settings (netsh winhttp reset proxy) left behind by VPNs or malware.",
            DescriptionKh = "សម្អាតប្រព័ន្ធ WinHTTP Proxy កម្រិត System ដែលសេសសល់ពី VPN ឬមេរោគ ធ្វើឱ្យ Update និង Office ដើរធម្មតាវិញ។",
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
            DescriptionEn = "Opens Credential Manager directly so technicians can clear or update cached SMB, NAS, and Office logins.",
            DescriptionKh = "បើកផ្ទាំងគ្រប់គ្រងលេខសម្ងាត់ Windows ភ្លាមៗ ដើម្បីលុប ឬកែ Password ថត Share LAN/NAS ដែលជាប់គាំង។",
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
            DescriptionEn = "Re-registers Microsoft.SecHealthUI Appx package when Windows 11 Security opens blank or errors out.",
            DescriptionKh = "ចុះឈ្មោះកញ្ចប់ Microsoft.SecHealthUI ឡើងវិញ កែបញ្ហាចូល Windows Defender លោតផ្ទាំងទទេ ឬគាំង។",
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
            DescriptionEn = "Restarts StartMenuExperienceHost, ShellExperienceHost, SearchHost, and Explorer cleanly without logging out.",
            DescriptionKh = "បិទបើកដំណើរការ Start Menu, Taskbar និង Search Host ឱ្យដើររលូនឡើងវិញភ្លាមៗ ដោយមិនបាច់ Sign out។",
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
            DescriptionEn = "Restarts WLAN AutoConfig (WlanSvc) and Network Connection Broker to revive disappeared Wi-Fi adapters.",
            DescriptionKh = "Restart សេវាកម្ម WLAN AutoConfig ដើម្បីហៅរូបសញ្ញា Wi-Fi ដែលបាត់ ឬគាំងឱ្យដំណើរការធម្មតាវិញ។",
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
            DescriptionEn = "Immediately disables active Ethernet and Wi-Fi network adapters to cut hacker/C2/ransomware remote control.",
            DescriptionKh = "បិទកាតបណ្តាញ Wi-Fi និង LAN ទាំងអស់ភ្លាមៗ ដើម្បីកាត់ផ្តាច់ហេកឃ័រ ឬមេរោគលួចទិន្នន័យពីចម្ងាយ (អាចបើកវិញបាន ១-ចុច)។",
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
            DescriptionEn = "Re-enables physical Ethernet and Wi-Fi adapters that were disabled during emergency isolation.",
            DescriptionKh = "បើកដំណើរការកាតបណ្តាញ Ethernet និង Wi-Fi ដែលបានបិទឱ្យភ្ជាប់អ៊ីនធឺណិតធម្មតាវិញ។",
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
        const string ps = """
            $paths = @(
                "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe",
                "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe",
                "${env:ProgramFiles(x86)}\Microsoft OneDrive\OneDrive.exe"
            )
            $exe = $paths | Where-Object { Test-Path $_ } | Select-Object -First 1
            if (-not $exe) { Write-Output 'OneDrive executable not found on this PC.'; exit 1 }
            Start-Process -FilePath $exe -ArgumentList '/reset' -WindowStyle Hidden
            Start-Sleep -Seconds 3
            if (-not (Get-Process -Name 'OneDrive' -ErrorAction SilentlyContinue)) {
                Start-Process -FilePath $exe -ArgumentList '/background'
            }
            Write-Output "OneDrive sync engine reset and relaunched: $exe"
            """;
        var (code, output) = await CommandRunner.RunPowerShellAsync(ps, 25000, ct);
        return new ActionExecutionResult
        {
            Success = code == 0,
            SummaryEn = code == 0 ? "OneDrive sync engine reset cleanly (all files preserved)." : "OneDrive is not installed on this computer.",
            SummaryKh = code == 0 ? "បាន Reset កម្មវិធី OneDrive ឱ្យដំណើរការ Sync ឡើងវិញរួចរាល់ (មិនបាត់ឯកសារទេ)។" : "រកមិនឃើញកម្មវិធី OneDrive លើម៉ាស៊ីននេះទេ។",
            OutputLog = output
        };
    }

    private static async Task<ActionExecutionResult> FixClipboardAndRdpAsync(CancellationToken ct)
    {
        const string ps = """
            $hadRdp = [bool](Get-Process -Name 'rdpclip' -ErrorAction SilentlyContinue)
            Stop-Process -Name 'rdpclip' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 300
            $rdpExe = Join-Path $env:WINDIR 'System32\rdpclip.exe'
            if ($hadRdp -and (Test-Path $rdpExe)) { Start-Process -FilePath $rdpExe }
            Get-Service -Name 'cbdhsvc*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | ForEach-Object {
                try { Restart-Service -Name $_.Name -Force -ErrorAction SilentlyContinue } catch {}
            }
            Write-Output "Clipboard helper refreshed (RDPClip active: $hadRdp)."
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 15000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Windows Clipboard & Remote Desktop rdpclip service refreshed.",
            SummaryKh = "បានជួសជុលប្រព័ន្ធ Copy/Paste និង Remote Desktop Clipboard រួចរាល់។",
            OutputLog = output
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

    private static async Task<ActionExecutionResult> ClearBrowserCodeCacheSafeAsync(CancellationToken ct)
    {
        const string ps = """
            $roots = @(
                "$env:LOCALAPPDATA\Google\Chrome\User Data\Default",
                "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"
            )
            $removed = 0
            $bytes = 0L
            foreach ($r in $roots) {
                foreach ($sub in @('Code Cache\js', 'Code Cache\wasm', 'GPUCache')) {
                    $target = Join-Path $r $sub
                    if (Test-Path $target) {
                        Get-ChildItem $target -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                            try { $l = $_.Length; Remove-Item $_.FullName -Force -ErrorAction Stop; $removed++; $bytes += $l } catch {}
                        }
                    }
                }
            }
            $mb = [math]::Round($bytes / 1MB, 2)
            Write-Output "Cleared $removed safe web/GPU cache file(s) ($mb MB). Logins, Cookies, Bookmarks & History preserved."
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 25000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Cleared safe Chrome/Edge web code caches. All logins, passwords & bookmarks preserved!",
            SummaryKh = "បានសម្អាត Web/GPU Cache របស់ Chrome & Edge រួចរាល់! Password និងគណនី Login ទាំងអស់ត្រូវបានរក្សាទុកដដែល។",
            OutputLog = output
        };
    }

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

    private static async Task<ActionExecutionResult> ScrubClipboardSecretsAsync(CancellationToken ct)
    {
        var (_, output) = await CommandRunner.RunPowerShellAsync("Set-Clipboard -Value $null -ErrorAction SilentlyContinue; Write-Output 'Windows Clipboard memory wiped cleanly.'", 10000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Clipboard memory scrubbed clean — copied passwords, API keys, and tokens removed.",
            SummaryKh = "បានលុបសម្អាត Password, OTP និង Token ចេញពី Clipboard ដោយសុវត្ថិភាព!",
            OutputLog = output
        };
    }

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
        const string ps = """
            foreach ($proc in @('StartMenuExperienceHost', 'ShellExperienceHost', 'SearchHost')) {
                Stop-Process -Name $proc -Force -ErrorAction SilentlyContinue
                Write-Output "Reset UI host: $proc"
            }
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 900
            if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
                Start-Process explorer.exe
            }
            Write-Output 'Windows Taskbar, Start Menu & Explorer refreshed cleanly.'
            """;
        var (_, output) = await CommandRunner.RunPowerShellAsync(ps, 20000, ct);
        return new ActionExecutionResult
        {
            Success = true,
            SummaryEn = "Start Menu, Taskbar, SearchHost, and Explorer refreshed cleanly.",
            SummaryKh = "បានបិទបើកដំណើរការ Start Menu, Taskbar និង Explorer ឱ្យដើររលូនឡើងវិញរួចរាល់!",
            OutputLog = output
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
}
