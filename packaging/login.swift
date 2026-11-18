import AppKit

if !NSRunningApplication.runningApplications(withBundleIdentifier: "app.vpngateconnect").isEmpty {
    exit(0)
}
let launcher = Bundle.main.bundleURL
let application = launcher.deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let configuration = NSWorkspace.OpenConfiguration()
configuration.activates = false
configuration.arguments = ["--background"]
NSWorkspace.shared.openApplication(at: application, configuration: configuration) { _, error in
    if let error {
        NSLog("VPN Gate Connect login launch failed: %@", String(describing: error))
    }
    exit(error == nil ? 0 : 1)
}
RunLoop.current.run()
