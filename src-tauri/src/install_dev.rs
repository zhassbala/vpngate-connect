use std::path::PathBuf;

const INSTALLED_HELPER: &str = "/Library/PrivilegedHelperTools/app.vpngateconnect.helper";

fn built_helper() -> Result<PathBuf, String> {
    std::env::current_exe()
        .map_err(|err| err.to_string())?
        .parent()
        .map(|dir| dir.join("helper"))
        .ok_or_else(|| "missing executable directory".into())
}

pub fn dev_helper_is_current() -> bool {
    let Ok(helper) = built_helper() else {
        return false;
    };
    match (std::fs::read(helper), std::fs::read(INSTALLED_HELPER)) {
        (Ok(built), Ok(installed)) => built == installed,
        _ => false,
    }
}

pub fn install_dev_helper() -> Result<(), String> {
    let helper = built_helper()?;
    if !helper.exists() {
        return Err(format!(
            "The helper binary is not next to the app ({}).",
            helper.display()
        ));
    }
    let script = include_str!("../../scripts/install-dev-helper.sh");
    let dir = std::env::temp_dir().join(format!("vpngate-install-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    // The administrator shell cannot read ~/Desktop. Copy first, as the user.
    let staged = dir.join("helper");
    std::fs::copy(&helper, &staged).map_err(|err| format!("stage helper: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|err| err.to_string())?;
    }
    let script_path = dir.join("install-dev-helper.sh");
    std::fs::write(&script_path, script).map_err(|err| err.to_string())?;
    let applescript = format!(
        "do shell script \"/bin/bash \" & quoted form of \"{}\" & \" \" & quoted form of \"{}\" with administrator privileges",
        script_path.display(),
        staged.display()
    );
    let output = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(applescript)
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            Err("Helper install was cancelled.".into())
        } else {
            Err(format!("Helper install failed: {detail}"))
        }
    }
}
