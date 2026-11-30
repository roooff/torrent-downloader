import Cocoa
import WebKit

// A window around the local app: starts app.py, shows its page, stops it on quit.
let home = URL(string: "http://127.0.0.1:8765/")!

final class AppDelegate: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate {
    var window: NSWindow!
    var web: WKWebView!
    let server = Process()
    var ready = false
    var quitting = false
    var pending: [URL] = []  // magnet links and .torrent files opened before the server was up

    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 860, height: 640),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "Torrent for Mac"
        window.minSize = NSSize(width: 480, height: 360)
        window.isReleasedWhenClosed = false
        web = WKWebView(frame: .zero)
        web.uiDelegate = self
        web.navigationDelegate = self
        window.contentView = web
        window.center()
        window.setFrameAutosaveName("main")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        startServer()
    }

    func startServer() {
        // The downloadable app carries its own tools; a locally built one uses Homebrew's.
        let resources = Bundle.main.resourceURL!.path
        let bundled = FileManager.default.isExecutableFile(atPath: resources + "/bin/python3")
        let pythons = bundled ? [resources + "/bin/python3"]
            : ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
        guard let python = pythons.first(where: { FileManager.default.isExecutableFile(atPath: $0) }),
              let script = Bundle.main.url(forResource: "app", withExtension: "py") else {
            return fail("Python 3 was not found.")
        }
        let output = Pipe()
        server.executableURL = URL(fileURLWithPath: python)
        server.arguments = ["-u", "-B", script.path, "--no-browser"]
        var environment = ProcessInfo.processInfo.environment
        environment["TD_PARENT"] = String(ProcessInfo.processInfo.processIdentifier)
        if bundled {
            environment["PATH"] = resources + "/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            environment["PYTHONHOME"] = resources + "/python"
            environment["TD_CA"] = resources + "/certs/cert.pem"
            environment["SSL_CERT_FILE"] = resources + "/certs/cert.pem"
            environment["CVD_CERTS_DIR"] = resources + "/certs/clamav"
            environment["OPENSSL_CONF"] = "/dev/null"
            environment["OPENSSL_MODULES"] = Bundle.main.privateFrameworksPath! + "/ossl-modules"
            environment["TD_BUNDLED"] = "1"
        }
        server.environment = environment
        server.standardOutput = output
        server.standardError = output
        var log = ""
        output.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            DispatchQueue.main.async {
                log = String((log + String(decoding: data, as: UTF8.self)).suffix(600))
                if !self.ready && log.contains("is running at") { self.serverReady() }
            }
        }
        server.terminationHandler = { _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                if !self.quitting { self.fail(log.isEmpty ? "The download engine stopped." : log) }
            }
        }
        do { try server.run() } catch { fail(error.localizedDescription) }
    }

    func serverReady() {
        ready = true
        web.load(URLRequest(url: home))
        pending.forEach(add)
        pending = []
    }

    func fail(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "Torrent for Mac cannot run"
        alert.informativeText = message
        alert.runModal()
        NSApp.terminate(nil)
    }

    func tell(_ title: String, _ detail: String = "") {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = detail
        alert.runModal()
    }

    // A web page can open a magnet link by itself, so nothing starts without a yes.
    func confirm(_ url: URL) -> Bool {
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let name = url.isFileURL ? url.lastPathComponent
            : parts?.queryItems?.first(where: { $0.name == "dn" })?.value ?? "Unnamed magnet link"
        let alert = NSAlert()
        alert.messageText = "Download this torrent?"
        alert.informativeText = String(name.prefix(200))
        let yes = alert.addButton(withTitle: "Download")
        let no = alert.addButton(withTitle: "Cancel")
        yes.keyEquivalent = ""
        no.keyEquivalent = "\r"
        return alert.runModal() == .alertFirstButtonReturn
    }

    func add(_ url: URL) {
        if !confirm(url) { return }
        var path = "api/add"
        var body = ["link": url.absoluteString]
        if url.isFileURL {
            guard let data = try? Data(contentsOf: url), data.count < 11_000_000 else {
                return tell("This torrent could not be added", "The file cannot be read or is too large.")
            }
            path = "api/add-file"
            body = ["content": data.base64EncodedString()]
        }
        var request = URLRequest(url: home.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-Torrent-App")
        request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: request) { data, response, error in
            if (response as? HTTPURLResponse)?.statusCode == 200 { return }
            let reply = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            let reason = reply?["error"] as? String ?? error?.localizedDescription ?? ""
            DispatchQueue.main.async { self.tell("This torrent could not be added", reason) }
        }.resume()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if ready { urls.forEach(add) } else { pending += urls }
        window?.makeKeyAndOrderFront(nil)
    }

    // Downloads go on when the window is closed; the Dock icon brings it back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        if server.isRunning {
            server.terminate()  // app.py saves its downloads and stops aria2
            server.waitUntilExit()
        }
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.beginSheetModal(for: window) { completionHandler($0 == .OK ? panel.urls : nil) }
    }

    // The window only ever shows the local app.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let url = action.request.url
        decisionHandler(url?.host == home.host && url?.port == home.port ? .allow : .cancel)
    }
}

// Without an Edit menu, Cmd+V would not paste a magnet link.
func makeMenu() -> NSMenu {
    let main = NSMenu()
    func submenu(_ title: String, _ items: [(String, Selector, String)]) {
        let holder = NSMenuItem()
        let menu = NSMenu(title: title)
        for (name, action, key) in items { menu.addItem(withTitle: name, action: action, keyEquivalent: key) }
        holder.submenu = menu
        main.addItem(holder)
    }
    submenu("Torrent for Mac", [("Hide Torrent for Mac", #selector(NSApplication.hide(_:)), "h"),
                                ("Quit Torrent for Mac", #selector(NSApplication.terminate(_:)), "q")])
    submenu("Edit", [("Undo", Selector(("undo:")), "z"), ("Cut", #selector(NSText.cut(_:)), "x"),
                     ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"),
                     ("Select All", #selector(NSText.selectAll(_:)), "a")])
    submenu("Window", [("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
                       ("Close", #selector(NSWindow.performClose(_:)), "w")])
    return main
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.mainMenu = makeMenu()
app.run()
