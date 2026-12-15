namespace ITS.Core;

public static class L
{
    public static AppLanguage Current { get; set; } = AppLanguage.Kh;

    public static string T(string en, string kh) => Current == AppLanguage.Kh ? kh : en;

    public static string SpecialistName(SpecialistArea area) => area switch
    {
        SpecialistArea.System => T("OS & System Specialist", "អ្នកជំនាញប្រព័ន្ធ Windows"),
        SpecialistArea.Network => T("Network Specialist", "អ្នកជំនាញបណ្តាញ Network"),
        SpecialistArea.Storage => T("Storage & Disk Specialist", "អ្នកជំនាញថាសផ្ទុកទិន្នន័យ"),
        SpecialistArea.Security => T("Security & Protection", "អ្នកជំនាញការពារសុវត្ថិភាព"),
        SpecialistArea.Hardware => T("Hardware & Drivers", "អ្នកជំនាញ Hardware & Driver"),
        _ => area.ToString()
    };

    public static string SeverityLabel(IssueSeverity severity) => severity switch
    {
        IssueSeverity.Critical => T("CRITICAL", "ធ្ងន់ធ្ងរ"),
        IssueSeverity.Warning => T("WARNING", "ត្រូវប្រុងប្រយ័ត្ន"),
        IssueSeverity.Info => T("INFO", "ព័ត៌មាន"),
        IssueSeverity.Ok => T("HEALTHY", "ល្អប្រសើរ"),
        _ => severity.ToString()
    };
}
