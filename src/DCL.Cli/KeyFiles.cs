using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace DCL.Cli;

/// <summary>Creation of a new key file with owner-only permissions applied at creation, and a best-effort check of the permissions of an existing key file.</summary>
internal static class KeyFiles
{
    /// <summary>
    /// Creates a new 32-byte random key file through ONE handle: the file is created with <see cref="FileMode.CreateNew"/> and, on Windows, with an owner-only
    /// protected ACL set at creation (so there is no window with inherited permissions); on Unix the creation mode is 0600. The key is written through the same
    /// handle. On failure the file this call created is zero-filled through that handle and deleted. Returns whether the restriction was applied. Prints and logs no key byte.
    /// </summary>
    public static bool Create(string path)
    {
        var full = OutputWriter.RequireFresh(path);
        var key = GC.AllocateArray<byte>(32, pinned: true); // pinned (review F4): no relocated, unzeroed copy
        RandomNumberGenerator.Fill(key);
        FileStream? stream = null;
        try
        {
            stream = OpenRestricted(full, out var restricted);
            stream.Write(key);
            stream.Flush(true);
            stream.Dispose();
            stream = null;
            return restricted;
        }
        catch
        {
            if (stream is not null)
            {
                // The stream exists only if this call created the file: it is the only file that is removed.
                OutputWriter.Discard(stream, full, key.Length, null);
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static FileStream OpenRestricted(string full, out bool restricted)
    {
        if (OperatingSystem.IsWindows())
        {
            var user = WindowsIdentity.GetCurrent().User;
            if (user is not null)
            {
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
                restricted = true;
                return new FileInfo(full).Create(FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.ReadPermissions | FileSystemRights.ChangePermissions | FileSystemRights.Delete, FileShare.None, 1, FileOptions.None, security);
            }

            restricted = false;
            return new FileStream(full, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, BufferSize = 1 });
        }

        restricted = true;
        return new FileStream(full, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, BufferSize = 1, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
    }

    /// <summary>
    /// Best effort: returns a warning when the key file's permissions allow principals other than the current user (and the always-privileged SYSTEM and Administrators) to
    /// read it, or <see langword="null"/> when nothing broader was found or the check is not possible. Never reads the key.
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

            var mode = File.GetUnixFileMode(path);
            const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;
            return (mode & Others) != 0
                ? "warning: the key file is accessible by group or others (permissions broader than the current user); run chmod 600 on it"
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException or ArgumentException)
        {
            return null;
        }
    }
}
