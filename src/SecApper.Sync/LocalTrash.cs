// Where files go when another device deleted them: the Windows Recycle Bin, never a hard delete
// (FR-SYNC-10). The user can always get them back from there or from the cloud trash.
using System.Runtime.InteropServices;

namespace SecApper.Sync;

public interface ILocalTrash
{
    void Remove(string path, bool isFolder);
}

public sealed class RecycleBinTrash(string fallbackFolder) : ILocalTrash
{
    private const uint FO_DELETE = 3;
    private const ushort FOF_SILENT = 0x0004;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOERRORUI = 0x0400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation(ref SHFILEOPSTRUCT op);

    public void Remove(string path, bool isFolder)
    {
        var op = new SHFILEOPSTRUCT
        {
            wFunc = FO_DELETE,
            pFrom = Path.GetFullPath(path) + "\0\0",
            fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI,
        };
        if (SHFileOperation(ref op) == 0 && !op.fAnyOperationsAborted && !File.Exists(path) && !Directory.Exists(path)) return;

        // No Recycle Bin (some drives, very long paths): keep a copy aside instead of deleting.
        string target = Path.Combine(fallbackFolder, DateTime.Now.ToString("yyyy-MM-dd"), Guid.NewGuid().ToString("N")[..8], Path.GetFileName(path));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        if (isFolder) Directory.Move(path, target);
        else File.Move(path, target);
    }
}
