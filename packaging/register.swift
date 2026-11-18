import Foundation
import ServiceManagement

let name = CommandLine.arguments.dropFirst().first ?? "app.vpngateconnect.helper.plist"
let service = SMAppService.daemon(plistName: name)
switch service.status {
case .enabled:
    fputs("already-enabled\n", stdout)
    exit(0)
default:
    break
}
do {
    try service.register()
    fputs("registered\n", stdout)
} catch {
    fputs("\(error)\n", stderr)
    exit(1)
}
