use std::ffi::{c_char, c_int, CStr, CString};

extern "C" {
    fn vg_confirm(title: *const c_char, message: *const c_char, primary: *const c_char) -> c_int;
    fn vg_request_notifications();
    fn vg_notify(id: *const c_char, title: *const c_char, body: *const c_char);
    fn vg_login_enabled() -> c_int;
    fn vg_set_login(enabled: c_int) -> c_int;
    fn vg_validate_engine(team: *const c_char, path: *const c_char) -> c_int;
    fn vg_set_dns(enabled: c_int) -> c_int;
    fn vg_helper_status() -> c_int;
    fn vg_register_helper() -> c_int;
    fn vg_xpc_request(team: *const c_char, request: *const c_char) -> *mut c_char;
    fn vg_xpc_serve(
        team: *const c_char,
        handler: extern "C" fn(*const c_char) -> *mut c_char,
        free_response: extern "C" fn(*mut c_char),
    ) -> c_int;
}

pub fn packaged() -> bool {
    std::env::current_exe().ok().is_some_and(|exe| {
        exe.ancestors()
            .nth(3)
            .and_then(|bundle| bundle.extension())
            .is_some_and(|extension| extension == "app")
    })
}

fn signing_team() -> Option<&'static str> {
    let value = option_env!("VPNGATE_TEAM_ID").unwrap_or_default();
    (value.len() == 10
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()))
    .then_some(value)
}

pub fn directory_preview() -> bool {
    packaged() && signing_team().is_none()
}

fn team() -> Result<CString, String> {
    let value = signing_team().ok_or("This build has no Developer ID team configured.")?;
    CString::new(value).map_err(|err| err.to_string())
}

pub fn helper_enabled() -> bool {
    unsafe { vg_helper_status() == 1 }
}

pub fn register_helper() -> Result<(), String> {
    team()?;
    match unsafe { vg_register_helper() } {
        0 => Ok(()),
        1 => Err("Allow VPN Gate Connect in System Settings, then try again.".into()),
        _ => Err("macOS could not register the VPN helper.".into()),
    }
}

pub fn request(message: &str) -> Result<String, String> {
    let team = team()?;
    let message = CString::new(message).map_err(|err| err.to_string())?;
    let response = unsafe { vg_xpc_request(team.as_ptr(), message.as_ptr()) };
    if response.is_null() {
        return Err("helper-unavailable".into());
    }
    let text = unsafe { CStr::from_ptr(response).to_string_lossy().into_owned() };
    unsafe { libc::free(response.cast()) };
    Ok(text)
}

pub fn serve(
    handler: extern "C" fn(*const c_char) -> *mut c_char,
    free_response: extern "C" fn(*mut c_char),
) -> Result<(), String> {
    let team = team()?;
    let code = unsafe { vg_xpc_serve(team.as_ptr(), handler, free_response) };
    Err(format!("XPC listener returned {code}"))
}

pub fn confirm(title: &str, message: &str, primary: &str) -> bool {
    let (Ok(title), Ok(message), Ok(primary)) = (
        CString::new(title),
        CString::new(message),
        CString::new(primary),
    ) else {
        return false;
    };
    unsafe { vg_confirm(title.as_ptr(), message.as_ptr(), primary.as_ptr()) != 0 }
}

pub fn login_enabled() -> bool {
    packaged() && unsafe { vg_login_enabled() != 0 }
}

pub fn set_login(enabled: bool) -> Result<(), String> {
    if !packaged() {
        return Err("Launch at Login is available in the installed app.".into());
    }
    match unsafe { vg_set_login(enabled.into()) } {
        0 => Ok(()),
        1 => Err("Allow VPN Gate Connect in System Settings to launch it at login.".into()),
        _ => Err("macOS could not change Launch at Login.".into()),
    }
}

pub fn request_notifications() {
    unsafe { vg_request_notifications() };
}

pub fn notify(id: &str, title: &str, body: &str) {
    if let (Ok(id), Ok(title), Ok(body)) =
        (CString::new(id), CString::new(title), CString::new(body))
    {
        unsafe { vg_notify(id.as_ptr(), title.as_ptr(), body.as_ptr()) };
    }
}

pub fn set_dns(enabled: bool) -> bool {
    unsafe { vg_set_dns(enabled.into()) != 0 }
}

pub fn validate_engine(path: &std::path::Path) -> Result<(), String> {
    if !packaged() {
        return Ok(());
    }
    use std::os::unix::ffi::OsStrExt;
    let team = team()?;
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|err| err.to_string())?;
    if unsafe { vg_validate_engine(team.as_ptr(), path.as_ptr()) } != 0 {
        Ok(())
    } else {
        Err("The bundled OpenVPN signature could not be verified.".into())
    }
}
