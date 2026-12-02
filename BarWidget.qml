import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Ui

BarWidget {
  id: root

  moduleName: "in.sanfire.shield"

  readonly property string pluginDir: {
    var url = String(Qt.resolvedUrl("."))
    if (url.indexOf("file://") === 0) url = url.slice(7)
    if (url.length > 1 && url.charAt(url.length - 1) === "/") url = url.slice(0, -1)
    return url
  }
  readonly property string enginePath: pluginDir + "/shield_engine.py"

  property var scanData: null
  property bool scanning: false
  property string statusNotice: ""

  readonly property string statusLevel: scanData && scanData.status ? String(scanData.status) : "IDLE"
  readonly property int alertTotal: scanData && scanData.summary ? Number(scanData.summary.alertTotal || 0) : 0
  readonly property int scanIntervalMs: Math.max(60, Number(root.setting("scanIntervalSec", 300))) * 1000
  readonly property bool auditMcpEnabled: root.setting("auditMcp", true) !== false
  readonly property bool alertOnDriftEnabled: root.setting("alertOnDrift", true) !== false

  readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false
  readonly property bool popoutSwitchClosing: panelLoader.item ? panelLoader.item.popoutSwitchClosing === true : false

  function open() {
    if (panelLoader.item) panelLoader.item.open()
  }
  function close() {
    if (panelLoader.item) panelLoader.item.close()
  }
  function toggle() {
    if (panelLoader.item) panelLoader.item.toggle()
  }
  function closeForPopoutSwitch() {
    if (panelLoader.item) panelLoader.item.closeForPopoutSwitch()
  }

  function injectPanel() {
    if (!panelLoader.item) return
    panelLoader.item.bar = root.bar
    panelLoader.item.anchorItem = button
    panelLoader.item.hostWidget = root
  }

  function buildArgs(subcommand) {
    var args = ["python3", root.enginePath, subcommand]
    if (!root.auditMcpEnabled) args.push("--no-mcp")
    return args
  }

  function runScan() {
    if (scanProc.running) return
    root.scanning = true
    scanProc.command = root.buildArgs("scan")
    scanProc.running = true
  }

  function pinBaseline() {
    if (actionProc.running) return
    root.scanning = true
    root.statusNotice = "Pinning baseline..."
    actionProc.pendingKind = "approve"
    actionProc.command = root.buildArgs("approve")
    actionProc.running = true
  }

  function exportReport() {
    if (actionProc.running) return
    root.statusNotice = "Exporting Markdown report..."
    actionProc.pendingKind = "export"
    actionProc.command = root.buildArgs("export")
    actionProc.running = true
  }

  function trustPlugin(pluginId, trustIt) {
    if (actionProc.running) return
    root.scanning = true
    root.statusNotice = (trustIt ? "Trusting " : "Removing trust for ") + pluginId + "..."
    actionProc.pendingKind = "trust"
    var args = root.buildArgs(trustIt ? "trust" : "untrust")
    args.push(String(pluginId))
    if (trustIt) args.push("--note", "Trusted from Shield panel")
    actionProc.command = args
    actionProc.running = true
  }

  function togglePlugin(pluginId, enableIt) {
    if (actionProc.running) return
    var verb = enableIt ? "enable" : "disable"
    root.statusNotice = (enableIt ? "Enabling " : "Disabling ") + pluginId + "..."
    actionProc.pendingKind = "toggle"
    actionProc.command = ["python3", root.enginePath, "toggle", "--id", String(pluginId), "--action", verb]
    actionProc.running = true
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight
  onBarChanged: injectPanel()

  Component.onCompleted: Qt.callLater(root.runScan)

  Timer {
    id: pollTimer
    interval: root.scanIntervalMs
    repeat: true
    running: true
    onTriggered: root.runScan()
  }

  Process {
    id: scanProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.scanning = false
        var raw = String(text || "").trim()
        if (raw.length === 0) return
        try {
          root.scanData = JSON.parse(raw)
        } catch (err) {
          root.statusNotice = "Scan parse error"
        }
      }
    }
    onExited: function(exitCode) {
      root.scanning = false
      if (exitCode !== 0 && !root.scanData) root.statusNotice = "Scanner exited " + exitCode
    }
  }

  Process {
    id: actionProc
    property string pendingKind: ""
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.scanning = false
        var raw = String(text || "").trim()
        if (raw.length === 0) return
        try {
          var parsed = JSON.parse(raw)
          if (actionProc.pendingKind === "approve") {
            root.scanData = parsed
            root.statusNotice = "Baseline pinned (" + (parsed.baselinePinnedAt || "now") + ")"
          } else if (actionProc.pendingKind === "export") {
            root.statusNotice = parsed.ok ? ("Saved: " + parsed.path) : "Export failed"
          } else if (actionProc.pendingKind === "toggle") {
            root.statusNotice = parsed.ok
              ? ((parsed.action === "enable" ? "Enabled " : "Disabled ") + parsed.id)
              : (parsed.error || "Toggle failed")
            if (parsed.ok) Qt.callLater(root.runScan)
          } else if (actionProc.pendingKind === "trust") {
            if (parsed.trustAction) {
              root.scanData = parsed
              root.statusNotice = (parsed.trustAction.action === "trust" ? "Trusted " : "Untrusted ") + parsed.trustAction.id
            } else {
              root.statusNotice = parsed.error || "Trust update failed"
            }
          }
        } catch (err) {
          root.statusNotice = "Action parse error"
        }
      }
    }
    onExited: function(exitCode) {
      root.scanning = false
      if (exitCode !== 0 && root.statusNotice.indexOf("failed") === -1) {
        root.statusNotice = "Action exited " + exitCode
      }
    }
  }

  Loader {
    id: panelLoader
    active: root.bar !== null
    source: Qt.resolvedUrl("Panel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      Qt.callLater(root.injectPanel)
    }
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    active: root.alertOnDriftEnabled && root.statusLevel === "ALERT"
    text: {
      if (root.scanning && !root.scanData) return "󰒃"
      if (root.alertTotal > 0) {
        return root.vertical ? ("󰒃\n" + root.alertTotal) : ("󰒃 " + root.alertTotal)
      }
      return "󰒃"
    }
    tooltipText: {
      if (!root.scanData || !root.scanData.summary) return "Omarchy Shield — auditing plugins & MCP"
      var s = root.scanData.summary
      return "Omarchy Shield · " + root.statusLevel + " · " + s.pluginCount + " plugins · " + s.mcpCount + " AI/MCP · " + s.driftCount + " drift"
    }
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.LeftButton) root.toggle()
      else if (buttonCode === Qt.RightButton) root.runScan()
    }
  }
}
