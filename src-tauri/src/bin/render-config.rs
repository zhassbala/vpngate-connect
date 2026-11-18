use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use vpngate_connect::directory::parse_ovpn;
use vpngate_connect::profile::{render, ProfileInput};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let source = flag(&args, "--source")?;
    let out = flag(&args, "--out")?;
    let management = flag(&args, "--management")?;
    let text = fs::read_to_string(&source).map_err(|err| format!("read {source}: {err}"))?;
    let mut material = parse_ovpn(&text)?;
    if let Some(ip) = optional_flag(&args, "--ip") {
        material.ip = ip
            .parse()
            .map_err(|_| format!("--ip is not an address: {ip}"))?;
    }
    if let Some(port) = optional_flag(&args, "--port") {
        material.port = port
            .parse()
            .map_err(|_| format!("--port is not a port: {port}"))?;
    }
    if let Some(proto) = optional_flag(&args, "--proto") {
        material.proto = vpngate_connect::model::Proto::parse(&proto)
            .ok_or_else(|| format!("--proto must be tcp or udp, got {proto}"))?;
    }
    let rendered = render(&ProfileInput {
        ip: material.ip,
        port: material.port,
        proto: material.proto,
        cert_pem: material.cert_pem,
        key_pem: material.key_pem,
        management_socket: PathBuf::from(management),
    })?;
    if rendered.contains("redirect-gateway")
        || rendered.contains("\nup ")
        || rendered.contains("\ndown ")
    {
        return Err("rendered config contains a directive the template must not emit".into());
    }
    let path = PathBuf::from(out);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    fs::write(&path, &rendered).map_err(|err| format!("write {}: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|err| err.to_string())?;
    }
    println!("{}", path.display());
    Ok(())
}

fn flag(args: &[String], name: &str) -> Result<String, String> {
    optional_flag(args, name).ok_or_else(|| format!("missing {name}"))
}

fn optional_flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}
