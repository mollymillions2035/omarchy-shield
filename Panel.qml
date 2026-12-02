import QtQuick
import Quickshell
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root

  moduleName: "in.sanfire.shield"
  manageIpc: false

  property var anchorItem: null
  property var hostWidget: null
  property int activeTab: 0
  property string expandedPluginId: ""

  readonly property var scanData: hostWidget ? hostWidget.scanData : null
  readonly property var summary: scanData && scanData.summary ? scanData.summary : ({
    pluginCount: 0,
    mcpCount: 0,
    highCount: 0,
    reviewCount: 0,
    driftCount: 0,
    alertTotal: 0
  })
  readonly property var pluginList: scanData && scanData.plugins ? scanData.plugins : []
  readonly property var mcpList: scanData && scanData.mcps ? scanData.mcps : []
  readonly property var driftList: scanData && scanData.drift ? scanData.drift : []
  readonly property string statusLevel: scanData && scanData.status ? String(scanData.status) : "SCANNING"
  readonly property bool isScanning: hostWidget ? hostWidget.scanning === true : false
  readonly property string noticeText: hostWidget ? String(hostWidget.statusNotice || "") : ""
  readonly property string fontFam: root.bar ? root.bar.fontFamily : Style.font.family
  readonly property color fg: root.barForeground
  readonly property color dimFg: Qt.darker(fg, 1.38)
  readonly property color accentCol: Commons.Color.accent
  readonly property color urgentCol: root.bar ? root.bar.urgent : Commons.Color.urgent

  function open() {
    root.controller.show()
    if (root.hostWidget && !root.scanData) root.hostWidget.runScan()
  }
  function close() {
    root.controller.hide()
  }
  function switchPanel(direction) {
    if (root.bar && typeof root.bar.switchPanelFrom === "function")
      return root.bar.switchPanelFrom(root.hostWidget || root, direction)
    return false
  }
  function gradeColor(grade) {
    var g = String(grade || "").toUpperCase()
    if (g === "HIGH" || g === "ALERT") return root.urgentCol
    if (g === "REVIEW" || g === "MEDIUM") return root.accentCol
    return root.fg
  }

  KeyboardPanel {
    id: panel
    anchorItem: root.anchorItem
    owner: root.hostWidget || root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(440))
    contentHeight: panel.fittedContentHeight(Math.min(Style.space(580), Math.max(Style.space(260), mainCol.implicitHeight)))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: root.close()
      onTabRequested: function(direction) { root.switchPanel(direction) }

      Column {
        id: mainCol
        width: parent.width
        spacing: Style.spacing.lg

        PanelHero {
          width: parent.width
          foreground: root.fg
          fontFamily: root.fontFam
          title: "Omarchy Shield"
          detail: root.statusLevel
          meta: root.scanData
            ? (root.summary.pluginCount + " plugins · " + root.summary.mcpCount + " AI/MCP · " + root.scanData.elapsedMs + "ms")
            : "Auditing local plugins & AI capabilities..."
          iconComponent: Component {
            Text {
              text: "󰒃"
              textFormat: Text.PlainText
              color: root.gradeColor(root.statusLevel)
              font.family: root.fontFam
              font.pixelSize: Style.font.display
            }
          }
          trailingControl: Component {
            PanelActionButton {
              iconText: root.isScanning ? "󰑐" : "󰑓"
              tooltipText: "Rescan plugins & MCP configs"
              foreground: root.fg
              fontFamily: root.fontFam
              enabled: !root.isScanning
              onClicked: if (root.hostWidget) root.hostWidget.runScan()
            }
          }
        }

        Row {
          id: tabRow
          width: parent.width
          spacing: Style.spacing.xs

          Repeater {
            model: [
              { label: "Overview", badge: "" },
              { label: "Plugins", badge: String(root.summary.pluginCount) },
              { label: "AI & MCP", badge: String(root.summary.mcpCount) },
              { label: "Diffs", badge: String(root.summary.driftCount) }
            ]

            delegate: Button {
              required property var modelData
              required property int index
              width: (tabRow.width - Style.spacing.xs * 3) / 4
              text: modelData.badge !== "" ? (modelData.label + " " + modelData.badge) : modelData.label
              selected: root.activeTab === index
              bordered: true
              foreground: root.fg
              accent: root.accentCol
              fontFamily: root.fontFam
              fontSize: Style.font.caption
              onClicked: root.activeTab = index
            }
          }
        }

        PanelSeparator {
          width: parent.width
          foreground: root.fg
        }

        Flickable {
          id: scrollArea
          width: parent.width
          height: Math.min(Style.space(370), Math.max(Style.space(120), bodyCol.implicitHeight))
          contentHeight: bodyCol.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds

          Column {
            id: bodyCol
            width: scrollArea.width
            spacing: Style.spacing.md

            // TAB 0: OVERVIEW
            Column {
              width: parent.width
              spacing: Style.spacing.md
              visible: root.activeTab === 0

              Row {
                width: parent.width
                spacing: Style.spacing.sm

                Repeater {
                  model: [
                    { k: "HIGH RISK", v: String(root.summary.highCount), hi: root.summary.highCount > 0 },
                    { k: "REVIEW", v: String(root.summary.reviewCount), hi: false },
                    { k: "DRIFT", v: String(root.summary.driftCount), hi: root.summary.driftCount > 0 },
                    { k: "BASELINE", v: (root.scanData && root.scanData.baselinePinned) ? "PINNED" : "UNSET", hi: false }
                  ]
                  delegate: BorderSurface {
                    required property var modelData
                    width: (bodyCol.width - Style.spacing.sm * 3) / 4
                    height: Style.space(52)
                    radius: Style.cornerRadius
                    color: Style.normalFill
                    borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                    Column {
                      anchors.centerIn: parent
                      spacing: Style.spacing.xxs
                      Text {
                        anchors.horizontalCenter: parent.horizontalCenter
                        text: modelData.v
                        textFormat: Text.PlainText
                        color: modelData.hi ? root.urgentCol : root.fg
                        font.family: root.fontFam
                        font.pixelSize: Style.font.subtitle
                        font.bold: true
                      }
                      Text {
                        anchors.horizontalCenter: parent.horizontalCenter
                        text: modelData.k
                        textFormat: Text.PlainText
                        color: root.dimFg
                        font.family: root.fontFam
                        font.pixelSize: Style.font.caption
                      }
                    }
                  }
                }
              }

              PanelSectionHeader {
                width: parent.width
                text: "TOP ATTENTION ITEMS"
                foreground: root.fg
                fontFamily: root.fontFam
              }

              Text {
                width: parent.width
                visible: root.summary.highCount === 0 && root.summary.reviewCount === 0 && root.summary.driftCount === 0
                text: "All installed plugins and local AI/MCP configs passed static capability checks with zero permission drift."
                  + ((root.summary.trustedCount || 0) > 0 ? (" " + root.summary.trustedCount + " trusted plugin(s) excluded from the status.") : "")
                textFormat: Text.PlainText
                color: root.dimFg
                font.family: root.fontFam
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WordWrap
              }

              Repeater {
                model: root.pluginList
                delegate: BorderSurface {
                  required property var modelData
                  visible: (modelData.effectiveScore !== undefined ? modelData.effectiveScore : modelData.score) >= 10
                  width: bodyCol.width
                  implicitHeight: visible ? ovPlugCol.implicitHeight + Style.spacing.md * 2 : 0
                  radius: Style.cornerRadius
                  color: Style.normalFill
                  borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                  Column {
                    id: ovPlugCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.spacing.md
                    spacing: Style.spacing.xs

                    Row {
                      width: parent.width
                      spacing: Style.spacing.sm
                      Text {
                        text: "[" + (modelData.effectiveGrade || modelData.grade) + "]"
                        textFormat: Text.PlainText
                        color: root.gradeColor(modelData.effectiveGrade || modelData.grade)
                        font.family: root.fontFam
                        font.pixelSize: Style.font.caption
                        font.bold: true
                      }
                      Text {
                        text: {
                          var eff = modelData.effectiveScore !== undefined ? modelData.effectiveScore : modelData.score
                          return modelData.name + " (" + eff + "/100" + (eff !== modelData.score ? (", raw " + modelData.score) : "") + ")"
                        }
                        textFormat: Text.PlainText
                        color: root.fg
                        font.family: root.fontFam
                        font.pixelSize: Style.font.bodySmall
                        font.bold: true
                        elide: Text.ElideRight
                        width: Math.max(0, parent.width - Style.space(66))
                      }
                    }

                    Text {
                      width: parent.width
                      text: "Capabilities: " + (modelData.capabilities && modelData.capabilities.length > 0 ? modelData.capabilities.join(", ") : "none")
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }
                  }
                }
              }

              Repeater {
                model: root.mcpList
                delegate: BorderSurface {
                  required property var modelData
                  visible: modelData.score >= 25
                  width: bodyCol.width
                  implicitHeight: visible ? ovMcpCol.implicitHeight + Style.spacing.md * 2 : 0
                  radius: Style.cornerRadius
                  color: Style.normalFill
                  borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                  Column {
                    id: ovMcpCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.spacing.md
                    spacing: Style.spacing.xs

                    Text {
                      width: parent.width
                      text: "[" + modelData.grade + "] MCP · " + modelData.name + " (" + modelData.client + ")"
                      textFormat: Text.PlainText
                      color: root.gradeColor(modelData.grade)
                      font.family: root.fontFam
                      font.pixelSize: Style.font.bodySmall
                      font.bold: true
                      elide: Text.ElideRight
                    }
                    Text {
                      width: parent.width
                      text: "Flags: " + (modelData.flags ? modelData.flags.join(", ") : "")
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }
                  }
                }
              }
            }

            // TAB 1: PLUGINS
            Column {
              width: parent.width
              spacing: Style.spacing.sm
              visible: root.activeTab === 1

              Text {
                width: parent.width
                visible: root.pluginList.length === 0
                text: "No third-party plugins found under ~/.config/omarchy/plugins/."
                textFormat: Text.PlainText
                color: root.dimFg
                font.family: root.fontFam
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WordWrap
              }

              Repeater {
                model: root.pluginList
                delegate: BorderSurface {
                  required property var modelData
                  readonly property bool isExpanded: root.expandedPluginId === modelData.id
                  width: bodyCol.width
                  implicitHeight: plugCardCol.implicitHeight + Style.spacing.md * 2
                  radius: Style.cornerRadius
                  color: Style.normalFill
                  borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                  Column {
                    id: plugCardCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.spacing.md
                    spacing: Style.spacing.xs

                    Row {
                      width: parent.width
                      spacing: Style.spacing.sm

                      Column {
                        width: parent.width - Style.space(156)
                        spacing: Style.spacing.xxs

                        Text {
                          width: parent.width
                          text: (modelData.trusted ? "[TRUSTED] " : "") + "[" + modelData.grade + " " + modelData.score + "] " + modelData.name
                          textFormat: Text.PlainText
                          color: modelData.trusted ? root.dimFg : root.gradeColor(modelData.effectiveGrade || modelData.grade)
                          font.family: root.fontFam
                          font.pixelSize: Style.font.bodySmall
                          font.bold: true
                          elide: Text.ElideRight
                        }
                        Text {
                          width: parent.width
                          text: modelData.id + " · v" + modelData.version + (modelData.enabled ? " · enabled" : " · disabled")
                          textFormat: Text.PlainText
                          color: root.dimFg
                          font.family: root.fontFam
                          font.pixelSize: Style.font.caption
                          elide: Text.ElideRight
                        }
                      }

                      Button {
                        readonly property bool trustActive: !!modelData.trust && (modelData.trust.state === "trusted" || modelData.trust.state === "partial")
                        width: Style.space(56)
                        text: trustActive ? "Untrust" : "Trust"
                        tooltipText: trustActive
                          ? "Count this plugin toward the Shield status again"
                          : "Trust this exact version (sha256:" + modelData.treeHash + "); any file change ends trust"
                        bordered: true
                        foreground: root.fg
                        accent: root.accentCol
                        fontFamily: root.fontFam
                        fontSize: Style.font.caption
                        enabled: !root.isScanning
                        onClicked: if (root.hostWidget) root.hostWidget.trustPlugin(modelData.id, !trustActive)
                      }

                      Button {
                        width: Style.space(36)
                        text: isExpanded ? "−" : "+"
                        bordered: true
                        foreground: root.fg
                        fontFamily: root.fontFam
                        fontSize: Style.font.caption
                        onClicked: root.expandedPluginId = isExpanded ? "" : modelData.id
                      }

                      Button {
                        visible: !modelData.isSelf
                        width: Style.space(44)
                        text: modelData.enabled ? "Off" : "On"
                        bordered: true
                        foreground: modelData.enabled ? root.urgentCol : root.fg
                        fontFamily: root.fontFam
                        fontSize: Style.font.caption
                        onClicked: if (root.hostWidget) root.hostWidget.togglePlugin(modelData.id, !modelData.enabled)
                      }
                    }

                    Text {
                      width: parent.width
                      visible: modelData.externalHosts && modelData.externalHosts.length > 0
                      text: "Hosts: " + (modelData.externalHosts ? modelData.externalHosts.join(", ") : "")
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }

                    Text {
                      width: parent.width
                      visible: !!modelData.trust
                      text: {
                        var t = modelData.trust
                        if (!t) return ""
                        var s = t.state === "expired"
                          ? "Trust expired: files changed since trusted (sha256:" + t.treeHash + " → " + modelData.treeHash + ")"
                          : t.state === "partial"
                            ? "Trusted codes: " + t.codes.join(", ") + " · effective " + modelData.effectiveGrade
                            : "Trusted — excluded from status"
                        if (t.note) s += " · " + t.note
                        return s
                      }
                      textFormat: Text.PlainText
                      color: modelData.trust && modelData.trust.state === "expired" ? root.accentCol : root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }

                    Column {
                      width: parent.width
                      visible: isExpanded
                      spacing: Style.spacing.xxs

                      Text {
                        width: parent.width
                        visible: !modelData.findings || modelData.findings.length === 0
                        text: "No risky capability patterns detected across " + modelData.fileCount + " files (sha256:" + modelData.treeHash + ")."
                        textFormat: Text.PlainText
                        color: root.dimFg
                        font.family: root.fontFam
                        font.pixelSize: Style.font.caption
                        wrapMode: Text.WordWrap
                      }

                      Repeater {
                        model: modelData.findings || []
                        delegate: Text {
                          required property var modelData
                          width: plugCardCol.width
                          text: "• [" + modelData.severity + "] " + modelData.code + " (" + modelData.file + ":" + modelData.line + ") — " + modelData.label + (modelData.trusted ? " (trusted)" : "")
                          textFormat: Text.PlainText
                          color: modelData.trusted ? root.dimFg : root.gradeColor(modelData.severity)
                          font.family: root.fontFam
                          font.pixelSize: Style.font.caption
                          wrapMode: Text.WordWrap
                        }
                      }
                    }
                  }
                }
              }
            }

            // TAB 2: AI & MCP
            Column {
              width: parent.width
              spacing: Style.spacing.sm
              visible: root.activeTab === 2

              Text {
                width: parent.width
                visible: root.mcpList.length === 0
                text: "No local MCP server or AI agent permission configs discovered (secret values are never read or displayed)."
                textFormat: Text.PlainText
                color: root.dimFg
                font.family: root.fontFam
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WordWrap
              }

              Repeater {
                model: root.mcpList
                delegate: BorderSurface {
                  required property var modelData
                  width: bodyCol.width
                  implicitHeight: mcpCardCol.implicitHeight + Style.spacing.md * 2
                  radius: Style.cornerRadius
                  color: Style.normalFill
                  borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                  Column {
                    id: mcpCardCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.spacing.md
                    spacing: Style.spacing.xxs

                    Text {
                      width: parent.width
                      text: "[" + modelData.grade + " " + modelData.score + "] " + modelData.name + " · " + modelData.client
                      textFormat: Text.PlainText
                      color: root.gradeColor(modelData.grade)
                      font.family: root.fontFam
                      font.pixelSize: Style.font.bodySmall
                      font.bold: true
                      elide: Text.ElideRight
                    }
                    Text {
                      width: parent.width
                      text: modelData.transport + " · " + modelData.target
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      elide: Text.ElideRight
                    }
                    Text {
                      width: parent.width
                      visible: modelData.flags && modelData.flags.length > 0
                      text: "Flags: " + (modelData.flags ? modelData.flags.join(", ") : "")
                      textFormat: Text.PlainText
                      color: root.fg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }
                    Text {
                      width: parent.width
                      visible: modelData.envKeys && modelData.envKeys.length > 0
                      text: "Secret env keys (values redacted): " + (modelData.envKeys ? modelData.envKeys.join(", ") : "")
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }
                  }
                }
              }
            }

            // TAB 3: PERMISSION DIFFS
            Column {
              width: parent.width
              spacing: Style.spacing.sm
              visible: root.activeTab === 3

              Text {
                width: parent.width
                text: (root.scanData && root.scanData.baselinePinned)
                  ? ("Baseline pinned: " + root.scanData.baselinePinnedAt)
                  : "No baseline pinned yet. Click 'Pin Baseline' below to freeze current plugin hashes & capabilities so future updates show exact permission diffs."
                textFormat: Text.PlainText
                color: root.dimFg
                font.family: root.fontFam
                font.pixelSize: Style.font.caption
                wrapMode: Text.WordWrap
              }

              Text {
                width: parent.width
                visible: root.scanData && root.scanData.baselinePinned && root.driftList.length === 0
                text: "Zero permission or file-hash drift since your pinned baseline."
                textFormat: Text.PlainText
                color: root.fg
                font.family: root.fontFam
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WordWrap
              }

              Repeater {
                model: root.driftList
                delegate: BorderSurface {
                  required property var modelData
                  width: bodyCol.width
                  implicitHeight: driftCol.implicitHeight + Style.spacing.md * 2
                  radius: Style.cornerRadius
                  color: Style.normalFill
                  borderSpec: Border.controlSpec("normal", root.fg, root.accentCol)

                  Column {
                    id: driftCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.spacing.md
                    spacing: Style.spacing.xxs

                    Text {
                      width: parent.width
                      text: "[" + modelData.severity + "] " + modelData.kind + " · " + modelData.target
                      textFormat: Text.PlainText
                      color: root.gradeColor(modelData.severity)
                      font.family: root.fontFam
                      font.pixelSize: Style.font.bodySmall
                      font.bold: true
                      elide: Text.ElideRight
                    }
                    Text {
                      width: parent.width
                      text: modelData.detail
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFam
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }
                  }
                }
              }
            }
          }
        }

        PanelSeparator {
          width: parent.width
          foreground: root.fg
        }

        Text {
          width: parent.width
          visible: root.noticeText !== ""
          text: root.noticeText
          textFormat: Text.PlainText
          color: root.dimFg
          font.family: root.fontFam
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
        }

        Row {
          id: footerRow
          width: parent.width
          spacing: Style.spacing.sm

          Button {
            width: (footerRow.width - Style.spacing.sm) / 2
            text: "Pin Baseline"
            bordered: true
            foreground: root.fg
            accent: root.accentCol
            fontFamily: root.fontFam
            fontSize: Style.font.bodySmall
            onClicked: if (root.hostWidget) root.hostWidget.pinBaseline()
          }

          Button {
            width: (footerRow.width - Style.spacing.sm) / 2
            text: "Export Report"
            bordered: true
            foreground: root.fg
            accent: root.accentCol
            fontFamily: root.fontFam
            fontSize: Style.font.bodySmall
            onClicked: if (root.hostWidget) root.hostWidget.exportReport()
          }
        }
      }
    }
  }
}
