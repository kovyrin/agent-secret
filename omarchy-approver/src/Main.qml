import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

// One request, one decision. The window has a fixed size, so Hyprland floats
// it instead of tiling it, and it fits its content up to the screen height.
ApplicationWindow {
    id: win
    readonly property int cardWidth: 600
    readonly property int pad: 20
    readonly property color muted: theme.colors.dark_foreground || theme.colors.muted
    readonly property color surface: theme.colors.lighter_background || Qt.lighter(theme.background, 1.08)
    readonly property color line: theme.colors.selection
    readonly property real remaining: request.remainingSeconds
    readonly property color phase: remaining > 60 ? theme.colors.green
                                 : remaining > 15 ? theme.colors.yellow : theme.colors.red
    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft

    readonly property int fitHeight: Math.ceil(Math.min(card.implicitHeight, Screen.desktopAvailableHeight - 96))
    width: cardWidth
    height: fitHeight
    minimumWidth: cardWidth
    maximumWidth: cardWidth
    minimumHeight: fitHeight
    maximumHeight: fitHeight
    visible: true
    title: qsTr("Agent Secret")
    color: theme.background
    font.family: "monospace"
    font.pixelSize: 13

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    Component.onCompleted: request.arm()
    onClosing: request.deny()

    // Escape is the safe answer. Approval needs a deliberate chord: a bare
    // Return or Space meant for another window must never approve.
    Shortcut { sequence: "Escape"; onActivated: request.deny() }
    Shortcut { sequences: ["Ctrl+Return", "Ctrl+Enter"]; onActivated: request.approve() }
    // A request taller than the screen scrolls from the keyboard too.
    function scrollBy(dy) {
        body.contentY = Math.max(0, Math.min(body.contentHeight - body.height, body.contentY + dy))
    }
    Shortcut { sequence: "Down"; onActivated: win.scrollBy(40) }
    Shortcut { sequence: "Up"; onActivated: win.scrollBy(-40) }
    Shortcut { sequence: "PgDown"; onActivated: win.scrollBy(body.height - 40) }
    Shortcut { sequence: "PgUp"; onActivated: win.scrollBy(40 - body.height) }

    // A zero-width space after each slash lets paths and references wrap at a
    // separator. Request text arrives with invisible characters already escaped,
    // so the only zero-width spaces shown are these.
    function breakable(text) { return text.replace(/\//g, "/\u200b") }

    function clock(seconds) {
        const s = Math.ceil(seconds)
        return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0")
    }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            id: card
            anchors.fill: parent
            spacing: 0

            // Header: who is asking and how long is left.
            RowLayout {
                Layout.fillWidth: true
                Layout.margins: win.pad
                Layout.bottomMargin: 12
                spacing: 10

                Label {
                    text: "\uf023"
                    color: theme.accent
                    font.pixelSize: 16
                }
                Label {
                    text: qsTr("Agent Secret")
                    color: win.muted
                    font.pixelSize: 12
                    font.letterSpacing: 1.2
                    font.capitalization: Font.AllUppercase
                }
                Item { Layout.fillWidth: true }
                Label {
                    objectName: "countdown"
                    text: win.clock(win.remaining)
                    color: win.phase
                    font.pixelSize: 13
                    font.bold: true
                    font.features: { "tnum": 1 }
                }
            }

            // The request's lifetime, draining from the start.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 2
                color: win.line
                visible: request.ttlSeconds > 0
                Rectangle {
                    height: parent.height
                    width: parent.width * Math.max(0, Math.min(1, win.remaining / request.ttlSeconds))
                    color: win.phase
                    Behavior on width { NumberAnimation { duration: 250 } }
                }
            }

            // Everything to review shows in full: text wraps rather than
            // elides, and the body scrolls once it outgrows the screen.
            Flickable {
                id: body
                objectName: "body"
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.minimumHeight: 120
                implicitHeight: content.implicitHeight + 2 * win.pad
                contentHeight: implicitHeight
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: body.contentHeight > body.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }

                ColumnLayout {
                    id: content
                    x: win.pad
                    y: win.pad
                    width: body.width - 2 * win.pad
                    spacing: 16

                    Label {
                        objectName: "headline"
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        font.pixelSize: 18
                        font.bold: true
                        color: theme.colors.bright_foreground || theme.foreground
                        text: request.exec ? qsTr("Run %1 with %Ln secrets?", "", request.secrets.length).arg(request.program)
                                           : qsTr("Show the fields of %Ln items?", "", request.secrets.length)
                    }

                    // The agent's stated reason, quoted as it sent it.
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 12
                        Rectangle {
                            Layout.fillHeight: true
                            Layout.preferredWidth: 3
                            color: theme.accent
                        }
                        Label {
                            objectName: "reason"
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: request.reason
                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                            font.pixelSize: 14
                        }
                    }

                    // Every caution together, so none hides another.
                    Rectangle {
                        id: warningPanel
                        objectName: "warnings"
                        visible: request.warnings.length > 0
                        Layout.fillWidth: true
                        implicitHeight: warningList.implicitHeight + 20
                        radius: Math.min(4, theme.radius)
                        color: Qt.tint(theme.background, Qt.rgba(theme.colors.red.r, theme.colors.red.g, theme.colors.red.b, 0.10))
                        border.color: Qt.rgba(theme.colors.red.r, theme.colors.red.g, theme.colors.red.b, 0.45)
                        ColumnLayout {
                            id: warningList
                            anchors.fill: parent
                            anchors.margins: 10
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 4
                            Repeater {
                                model: request.warnings
                                delegate: Label {
                                    required property string modelData
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                    objectName: "warningText"
                                    color: theme.warningForeground(warningPanel.color)
                                    text: "\uf071  " + modelData
                                }
                            }
                        }
                    }

                    // Where and what runs.
                    GridLayout {
                        Layout.fillWidth: true
                        columns: 2
                        columnSpacing: 14
                        rowSpacing: 8

                        Label {
                            visible: request.exec
                            Layout.alignment: Qt.AlignTop
                            text: qsTr("Command")
                            color: win.muted
                        }
                        ColumnLayout {
                            visible: request.exec
                            Layout.fillWidth: true
                            spacing: 2
                            Label {
                                objectName: "command"
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: win.breakable(request.commandLine)
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                            }
                            Label {
                                objectName: "resolved"
                                Layout.fillWidth: true
                                visible: request.showProgramPath
                                textFormat: Text.PlainText
                                text: qsTr("runs %1").arg(win.breakable(request.programPath))
                                color: win.muted
                                font.pixelSize: 11
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                            }
                        }

                        Label {
                            Layout.alignment: Qt.AlignTop
                            text: qsTr("Folder")
                            color: win.muted
                        }
                        Label {
                            objectName: "folder"
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: win.breakable(request.directory)
                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                        }
                    }

                    // Secrets: the alias the program sees and where it comes from.
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 6

                        Label {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                            color: win.muted
                            font.pixelSize: 11
                            font.letterSpacing: 1.2
                            text: (request.exec ? qsTr("SECRETS") : qsTr("ITEMS"))
                                  + (request.accounts.length === 1 ? "  ·  " + request.accounts[0] : "")
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            implicitHeight: secretList.implicitHeight + 2
                            color: win.surface
                            radius: Math.min(4, theme.radius)
                            border.color: win.line

                            ColumnLayout {
                                id: secretList
                                objectName: "secrets"
                                x: 1
                                y: 1
                                width: parent.width - 2
                                spacing: 0

                                Repeater {
                                    model: request.secrets
                                    delegate: Item {
                                        id: row
                                        required property var modelData
                                        required property int index
                                        Layout.fillWidth: true
                                        implicitHeight: rowContent.implicitHeight + 22

                                        Rectangle {
                                            visible: row.index > 0
                                            width: parent.width
                                            height: 1
                                            color: win.line
                                        }
                                        TextMetrics {
                                            id: refWidth
                                            font: win.font
                                            text: win.breakable(row.modelData.ref)
                                        }
                                        ColumnLayout {
                                            id: rowContent
                                            x: 14
                                            y: 11
                                            width: parent.width - 28
                                            spacing: 3
                                            // The reference sits beside the alias when both fit
                                            // on one line, and wraps underneath it otherwise.
                                            readonly property bool beside: !request.exec
                                                || alias.implicitWidth + 16 + refWidth.advanceWidth <= width

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 16
                                                Label {
                                                    id: alias
                                                    visible: request.exec
                                                    Layout.maximumWidth: rowContent.width
                                                    textFormat: Text.PlainText
                                                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                                    text: row.modelData.alias
                                                    font.bold: true
                                                }
                                                Label {
                                                    objectName: "ref"
                                                    visible: rowContent.beside
                                                    Layout.fillWidth: true
                                                    textFormat: Text.PlainText
                                                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                                    text: win.breakable(row.modelData.ref)
                                                    color: request.exec ? win.muted : theme.foreground
                                                    horizontalAlignment: request.exec ? Text.AlignRight : Text.AlignLeft
                                                }
                                            }
                                            Label {
                                                objectName: "ref"
                                                visible: !rowContent.beside
                                                Layout.fillWidth: true
                                                textFormat: Text.PlainText
                                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                                text: win.breakable(row.modelData.ref)
                                                color: win.muted
                                            }
                                            Label {
                                                visible: request.accounts.length > 1
                                                Layout.fillWidth: true
                                                textFormat: Text.PlainText
                                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                                text: win.breakable(row.modelData.account)
                                                color: win.muted
                                                font.pixelSize: 11
                                                horizontalAlignment: rowContent.beside && request.exec ? Text.AlignRight : Text.AlignLeft
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 1
                color: win.line
            }

            // Decisions. Buttons never take focus, so Space and Return reach nothing.
            RowLayout {
                Layout.fillWidth: true
                Layout.margins: win.pad
                Layout.topMargin: 14
                Layout.bottomMargin: 14
                spacing: 10

                Label {
                    Layout.fillWidth: true
                    text: qsTr("Esc deny · Ctrl+Enter approve")
                    color: win.muted
                    font.pixelSize: 11
                    elide: Text.ElideRight
                }
                Button {
                    id: denyButton
                    objectName: "deny"
                    text: qsTr("Deny")
                    flat: true
                    focusPolicy: Qt.NoFocus
                    font.family: "monospace"
                    Material.roundedScale: theme.radius
                    onClicked: request.deny()
                }
                Button {
                    id: approveButton
                    objectName: "approve"
                    text: qsTr("Approve once")
                    highlighted: true
                    Material.elevation: 0
                    enabled: request.armed
                    focusPolicy: Qt.NoFocus
                    font.family: "monospace"
                    font.bold: true
                    Material.roundedScale: theme.radius
                    onClicked: request.approve()
                    background: Rectangle {
                        implicitHeight: 40
                        implicitWidth: 120
                        radius: Math.min(4, theme.radius)
                        color: approveButton.pressed ? Qt.darker(theme.accent, 1.15)
                             : approveButton.hovered ? Qt.lighter(theme.accent, 1.08) : theme.accent
                        opacity: approveButton.enabled ? 1 : 0.5
                    }
                    // A highlighted button colors its caption by Material's
                    // own rule, so set it to read on the accent.
                    contentItem: Label {
                        text: approveButton.text
                        font: approveButton.font
                        color: theme.accentForeground
                        opacity: approveButton.enabled ? 1 : 0.6
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }
}
