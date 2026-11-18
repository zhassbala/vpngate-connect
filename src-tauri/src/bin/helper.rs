fn main() {
    if let Err(err) = vpngate_connect::helper_runtime::run() {
        eprintln!("helper: {err}");
        std::process::exit(1);
    }
}
