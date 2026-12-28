// SPDX-License-Identifier: MIT
// Read-only KWin 6 window visibility observer for aurora-qos.
// Installed root-owned at /usr/share/aurora/qos/kwin-observer.js.
"use strict";

(function () {
    function emitSnapshot() {
        var active = workspace.activeWindow;
        var currentDesktop = workspace.currentDesktop;
        var list = workspace.windowList();
        var out = [];

        for (var i = 0; i < list.length; i++) {
            var w = list[i];
            if (!w || !w.pid || w.pid <= 0) {
                continue;
            }
            var focused = (active === w);
            var pinned = !!w.onAllDesktops;
            var onDesktop = pinned;
            if (!onDesktop && w.desktops && w.desktops.length) {
                for (var j = 0; j < w.desktops.length; j++) {
                    if (w.desktops[j] === currentDesktop) {
                        onDesktop = true;
                        break;
                    }
                }
            }
            var visible = focused || (!w.minimized && onDesktop);
            out.push({
                id: String(w.internalId || w.windowId || i),
                pid: w.pid,
                app_id: String(w.resourceClass || "").toLowerCase(),
                focused: focused,
                visible: visible,
                pinned: pinned,
                workspace: currentDesktop ? String(currentDesktop.name || currentDesktop.id || "") : ""
            });
        }

        callDBus(
            "org.aurorasilicon.QosObserver",
            "/Observer",
            "org.aurorasilicon.QosObserver",
            "Snapshot",
            JSON.stringify({ windows: out })
        );
    }

    function watchWindow(w) {
        if (!w) {
            return;
        }
        if (w.minimizedChanged && w.minimizedChanged.connect) {
            w.minimizedChanged.connect(emitSnapshot);
        }
        if (w.desktopsChanged && w.desktopsChanged.connect) {
            w.desktopsChanged.connect(emitSnapshot);
        }
        if (w.onAllDesktopsChanged && w.onAllDesktopsChanged.connect) {
            w.onAllDesktopsChanged.connect(emitSnapshot);
        }
    }

    var initial = workspace.windowList();
    for (var k = 0; k < initial.length; k++) {
        watchWindow(initial[k]);
    }

    workspace.windowActivated.connect(emitSnapshot);
    workspace.windowAdded.connect(function (w) {
        watchWindow(w);
        emitSnapshot();
    });
    workspace.windowRemoved.connect(emitSnapshot);
    workspace.currentDesktopChanged.connect(emitSnapshot);
    emitSnapshot();
})();
