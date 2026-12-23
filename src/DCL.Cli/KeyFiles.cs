using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace DCL.Cli;

/// <summary>Creation of a new key file with owner-only permissions applied at creation and verified before the key is written, and a best-effort check of an existing key file.</summary>
internal static class KeyFiles
{
    /// <summary>Gets or sets a replacement for the permission check on the current thread (tests only: simulates a file system that ignores permissions).</summary>
    [field: ThreadStatic]
    internal static Func<FileStream, bool>? CheckForTests { get; set; }

    /// <summary>
    /// Creates a new 32-byte random key file through ONE handle: <see cref="FileMode.CreateNew"/> with an owner-only protected ACL (Windows) or mode 0600 (Unix) set at
    /// creation, so there is no window with inherited permissions. The permissions are then read back through that handle: a file system without access control
    /// (FAT32, exFAT, some network and bridge file systems) accepts the request and ignores it. In that case nothing is written, the empty file is removed and the command
    /// fails, unless <paramref name="allowUnprotected"/> is set. Returns whether the file is owner-only. Prints and logs no key byte.
    /// </summary>
    public static bool Create(string path, bool allowUnprotected)
    {
        var full = OutputWriter.RequireFresh(path);
        var key = GC.AllocateArray<byte>(32, pinned: true); // pinned (review F4): no relocated, unzeroed copy
        FileStream? stream = null;
        long written = 0;
        using var tracked = OutputWriter.Track();
        try
        {
            stream = OpenRestricted(full, FileShare.None);
            var restricted = CheckOwnerOnly(stream);
            if (!restricted && !allowUnprotected)
            {
                throw new CliException(CliApp.IoError, "the file system does not enforce owner-only permissions, so the key file would be readable by others; nothing was written. Choose another location or pass --allow-unprotected");
            }

            RandomNumberGenerator.Fill(key);
            written = key.Length;
            stream.Write(key);
            stream.Flush(true);
            tracked.Commit();
            stream.Dispose();
            stream = null;
            return restricted;
        }
        catch
        {
            if (stream is not null)
            {
                // The stream exists only if this call created the file: it is the only file that is removed.
                OutputWriter.Discard(stream, full, written, null);
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Reads back, through the open handle, whether the file is owner-only (or the test replacement on this thread).</summary>
    internal static bool CheckOwnerOnly(FileStream stream) => (CheckForTests ?? IsOwnerOnly)(stream);

    /// <summary>Creates a new file whose owner-only permissions are part of the creation call (Windows: protected ACL; Unix: mode 0600).</summary>
    internal static FileStream OpenRestricted(string full, FileShare share)
    {
        if (OperatingSystem.IsWindows())
        {
            var user = WindowsIdentity.GetCurrent().User;
            if (user is not null)
            {
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
                return new FileInfo(full).Create(FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.ReadPermissions | FileSystemRights.ChangePermissions | FileSystemRights.Delete, share, 1, FileOptions.None, security);
            }

            return new FileStream(full, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = share, BufferSize = 1 });
        }

        return new FileStream(full, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = share, BufferSize = 1, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
    }

    /// <summary>Reads the effective permissions back through the open handle. Anything that cannot be read or is broader than the owner is "not owner-only".</summary>
    private static bool IsOwnerOnly(FileStream stream)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var user = WindowsIdentity.GetCurrent().User;
                return user is not null && GrantsOnly(stream.GetAccessControl(), user);
            }

            return IsOwnerOnly(File.GetUnixFileMode(stream.SafeFileHandle));
        }
        catch (Exception ex) when (IsCheckFailure(ex))
        {
            return false;
        }
    }

    /// <summary>True when no group or other permission bit is set.</summary>
    internal static bool IsOwnerOnly(UnixFileMode mode) =>
        (mode & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute)) == 0;

    /// <summary>True when the ACL is protected from inheritance and grants access to <paramref name="user"/> alone (a missing ACL grants access to everyone).</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static bool GrantsOnly(FileSecurity security, SecurityIdentifier user)
    {
        var allowed = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Where(r => r.AccessControlType == AccessControlType.Allow).ToList();
        return security.AreAccessRulesProtected && allowed.Count > 0 && allowed.TrueForAll(r => r.IdentityReference.Equals(user));
    }

    /// <summary>
    /// Best effort: returns a warning when the key file's permissions allow principals other than the current user (and the always-privileged SYSTEM and Administrators) to
    /// read it, or when they cannot be checked; <see langword="null"/> when nothing broader was found. Never reads the key.
    /// </summary>
    public static string? PermissionWarning(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var me = WindowsIdentity.GetCurrent().User;
                var security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
                foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & (FileSystemRights.ReadData | FileSystemRights.FullControl)) == 0)
                    {
                        continue;
                    }

                    var sid = (SecurityIdentifier)rule.IdentityReference;
                    if ((me is not null && sid.Equals(me)) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                    {
                        continue;
                    }

                    return "warning: the key file can be read by other accounts (its permissions are broader than the current user); restrict them or create the key with 'dcl keygen'";
                }

                return null;
            }

            return IsOwnerOnly(File.GetUnixFileMode(path))
                ? null
                : "warning: the key file is accessible by group or others (permissions broader than the current user); run chmod 600 on it";
        }
        catch (Exception ex) when (IsCheckFailure(ex))
        {
            return "warning: the permissions of the key file could not be checked on this file system";
        }
    }

    private static bool IsCheckFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or InvalidOperationException or NotSupportedException or ArgumentException or System.ComponentModel.Win32Exception or PrivilegeNotHeldException;
}
