//! Windows DACL for the management-UI token file.
//!
//! The token grants access to the loopback UI, so the token file is rewritten
//! with a protected DACL that grants the current user and LocalSystem only.
//! Inherited entries are replaced rather than extended.

use std::{os::windows::ffi::OsStrExt as _, path::Path};

use anyhow::Context as _;
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree},
        Security::{
            ACL,
            Authorization::{
                EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW,
                SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
                TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_TYPE, TRUSTEE_W,
            },
            CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetLengthSid, GetTokenInformation,
            NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER,
            TokenUser, WinLocalSystemSid,
        },
        Storage::FileSystem::FILE_ALL_ACCESS,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::PCWSTR,
};

// SIDs are DWORD-aligned and SECURITY_MAX_SID_SIZE is 68 bytes.
const SYSTEM_SID_WORDS: usize = 17;

/// Replaces the file's DACL so only the current user and LocalSystem keep
/// access. Inherited entries are removed.
pub(crate) fn restrict_to_current_user_and_system(path: &Path) -> anyhow::Result<()> {
    let user_sid = current_user_sid()?;

    let mut system_sid = [0u32; SYSTEM_SID_WORDS];
    let mut system_sid_len = std::mem::size_of_val(&system_sid) as u32;
    unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            None,
            Some(PSID(system_sid.as_mut_ptr().cast())),
            &mut system_sid_len,
        )
    }
    .context("CreateWellKnownSid(WinLocalSystemSid)")?;

    let entries = [
        explicit_access(user_sid.as_ptr() as *mut u16, TRUSTEE_IS_USER),
        explicit_access(system_sid.as_ptr() as *mut u16, TRUSTEE_IS_WELL_KNOWN_GROUP),
    ];

    let mut acl: *mut ACL = std::ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(Some(&entries), None, &mut acl) };
    anyhow::ensure!(
        status == ERROR_SUCCESS,
        "SetEntriesInAclW failed: {status:?}"
    );

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl as *const ACL),
            None,
        )
    };
    let _ = unsafe { LocalFree(Some(HLOCAL(acl.cast()))) };
    anyhow::ensure!(
        status == ERROR_SUCCESS,
        "SetNamedSecurityInfoW failed: {status:?}"
    );
    Ok(())
}

fn explicit_access(sid: *mut u16, trustee_type: TRUSTEE_TYPE) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS.0,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: trustee_type,
            ptstrName: windows::core::PWSTR(sid),
            ..Default::default()
        },
    }
}

/// Copies the current process token's user SID into a DWORD-aligned buffer.
fn current_user_sid() -> anyhow::Result<Vec<u32>> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .context("OpenProcessToken")?;
    let _token = TokenHandle(token);

    let mut length = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut length) };
    anyhow::ensure!(
        length > 0,
        "GetTokenInformation(TokenUser) reported no size"
    );

    let mut buffer = vec![0u32; (length as usize).div_ceil(4)];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            length,
            &mut length,
        )
    }
    .context("GetTokenInformation(TokenUser)")?;

    // The buffer is DWORD-aligned, not necessarily TOKEN_USER-aligned.
    let user = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
    anyhow::ensure!(!user.User.Sid.0.is_null(), "token user SID is null");

    let sid_length = unsafe { GetLengthSid(user.User.Sid) } as usize;
    let mut copy = vec![0u32; sid_length.div_ceil(4)];
    unsafe {
        std::ptr::copy_nonoverlapping(
            user.User.Sid.0 as *const u8,
            copy.as_mut_ptr().cast::<u8>(),
            sid_length,
        )
    };
    Ok(copy)
}

struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_token_file_stays_readable_by_the_current_user() {
        let path = std::env::temp_dir().join(format!(
            "talen-acl-{}-{:?}.token",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"token").unwrap();
        restrict_to_current_user_and_system(&path).expect("restricting the token file");
        assert_eq!(std::fs::read(&path).unwrap(), b"token");
        std::fs::remove_file(&path).unwrap();
    }
}
