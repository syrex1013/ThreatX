package deep

import (
	"strings"
	"testing"
)

func TestFridaScripts(t *testing.T) {
	all := SSLPinningBypassScripts()
	if !strings.Contains(all["android"], "CertificatePinner") || !strings.Contains(all["ios"], "SecTrustEvaluate") {
		t.Fatalf("missing scripts: %+v", all)
	}
	one := SSLPinningBypassScripts("android")
	if len(one) != 1 || one["android"] == "" {
		t.Fatalf("filtered scripts = %+v", one)
	}
}

func TestAuditAndroidManifest(t *testing.T) {
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
<application>
<activity android:name=".MainActivity" android:exported="true">
<intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="myapp" android:host="open"/></intent-filter>
</activity>
<service android:name=".SyncService" android:exported="true"/>
<receiver android:name=".InternalReceiver" android:exported="false"/>
<provider android:name=".FileProvider" android:exported="false"/>
</application></manifest>`
	res := AuditAndroidManifest([]byte(manifest), "")
	if res.Error != "" || len(res.Components) != 2 {
		t.Fatalf("audit = %+v", res)
	}
	cmds := strings.Join(res.Components[0].Commands, " ")
	if !strings.Contains(cmds, "adb shell am start -n com.example.app/.MainActivity") || !strings.Contains(cmds, "android.intent.action.VIEW") || !strings.Contains(cmds, "myapp://open/test") {
		t.Fatalf("commands = %v", res.Components[0].Commands)
	}
	if !strings.Contains(strings.Join(res.Components[1].Commands, " "), "am startservice") {
		t.Fatalf("service command missing: %+v", res.Components[1])
	}
}

func TestAuditIOSPlist(t *testing.T) {
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.app</string>
<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key><array><string>myapp</string></array></dict></array>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/><key>NSAllowsLocalNetworking</key><true/></dict>
</dict></plist>`
	res := AuditIOSPlist([]byte(plist))
	if res.Error != "" || res.BundleID != "com.example.app" || !res.ArbitraryLoads || len(res.URLSchemes) != 1 {
		t.Fatalf("plist audit = %+v", res)
	}
	if len(res.Findings) < 3 || !strings.Contains(strings.Join(res.Commands, " "), "xcrun simctl openurl booted 'myapp://") {
		t.Fatalf("findings=%v commands=%v", res.Findings, res.Commands)
	}
}

func TestAuditElectron(t *testing.T) {
	pkg := []byte(`{"name":"desk","version":"1.0.0","main":"main.js"}`)
	main := `new BrowserWindow({webPreferences:{nodeIntegration: true, contextIsolation: false, sandbox: false, webSecurity: false}}); ipcMain.handle("x", () => child_process.exec(cmd));`
	preload := `const {contextBridge, ipcRenderer} = require("electron"); contextBridge.exposeInMainWorld("api", {run: (c) => ipcRenderer.invoke("run", c)}); shell.openExternal(url);`
	res := AuditElectron(pkg, main, preload)
	if res.Name != "desk" || len(res.Findings) < 5 {
		t.Fatalf("electron audit = %+v", res)
	}
	joined := strings.Join(res.Findings, " | ")
	for _, want := range []string{"nodeIntegration", "contextIsolation", "sandbox", "webSecurity", "shell.openExternal", "child_process", "contextBridge"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing finding %q: %s", want, joined)
		}
	}
	if len(res.ExposedIPC) == 0 {
		t.Fatal("expected exposed IPC extraction")
	}
}
