// Package deep generates mobile/desktop attack helpers: Frida TLS-pinning
// bypass scripts, Android exported-component/deep-link commands, iOS URL-scheme
// and ATS audits, and Electron renderer/IPC hardening checks.
package deep

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
)

// SSLPinningBypassScripts returns Frida hook scripts keyed by target platform.
func SSLPinningBypassScripts(targets ...string) map[string]string {
	android := `Java.perform(function () {
  var okhttp = ["okhttp3.CertificatePinner"];
  okhttp.forEach(function (name) {
    try {
      var Pinner = Java.use(name);
      Pinner.check.overload("java.lang.String", "java.util.List").implementation = function (host, pins) {
        console.log("[frida] bypassing OkHttp CertificatePinner for " + host);
      };
    } catch (e) {}
  });
  try {
    var TrustManagerUtils = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TrustManagerUtils.checkTrustedRecursive.implementation = function () {
      console.log("[frida] bypassing TrustManagerImpl");
      return Java.use("java.util.ArrayList").$new();
    };
  } catch (e) {}
  try {
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    SSLContext.init.overload("[Ljavax.net.ssl.KeyManager;", "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom").implementation = function (km, tm, sr) {
      var TrustAll = Java.registerClass({
        name: "com.threatx.TrustAll",
        implements: [Java.use("javax.net.ssl.X509TrustManager")],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      this.init(km, [TrustAll.$new()], sr);
    };
  } catch (e) {}
});`
	ios := `if (ObjC.available) {
  var SecTrustEvaluate = Module.findExportByName("Security", "SecTrustEvaluate");
  if (SecTrustEvaluate) {
    Interceptor.replace(SecTrustEvaluate, new NativeCallback(function (trust, result) {
      Memory.writeU32(result, 4); // kSecTrustResultProceed
      return 0;
    }, "int", ["pointer", "pointer"]));
  }
  var SecTrustEvaluateWithError = Module.findExportByName("Security", "SecTrustEvaluateWithError");
  if (SecTrustEvaluateWithError) {
    Interceptor.replace(SecTrustEvaluateWithError, new NativeCallback(function (trust, error) {
      return 1;
    }, "bool", ["pointer", "pointer"]));
  }
  console.log("[frida] iOS SecTrustEvaluate hooks installed");
} else {
  console.log("[frida] Objective-C runtime not available (expected on iOS)");
}`
	out := map[string]string{"android": android, "ios": ios}
	if len(targets) == 0 {
		return out
	}
	filtered := map[string]string{}
	for _, t := range targets {
		if v, ok := out[strings.ToLower(strings.TrimSpace(t))]; ok {
			filtered[strings.ToLower(strings.TrimSpace(t))] = v
		}
	}
	return filtered
}

// IntentTarget is one exported Android component and generated launch commands.
type IntentTarget struct {
	Component  string   `json:"component"`
	Type       string   `json:"type"`
	Exported   bool     `json:"exported"`
	Permission string   `json:"permission,omitempty"`
	Actions    []string `json:"actions,omitempty"`
	Schemes    []string `json:"schemes,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	Commands   []string `json:"commands,omitempty"`
}

// AndroidAuditResult summarizes manifest components and launch tests.
type AndroidAuditResult struct {
	Package    string         `json:"package,omitempty"`
	Components []IntentTarget `json:"components,omitempty"`
	Findings   []string       `json:"findings,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// AuditAndroidManifest extracts exported components, deep links and builds adb
// intent fuzzing commands from a decoded AndroidManifest.xml.
func AuditAndroidManifest(manifestXML []byte, pkg string) AndroidAuditResult {
	res := AndroidAuditResult{Package: pkg}
	var stack []string
	var cur *IntentTarget
	dec := xml.NewDecoder(strings.NewReader(string(manifestXML)))
	for {
		tok, err := dec.Token()
		if err != nil {
			if err != io.EOF && res.Error == "" {
				res.Error = err.Error()
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			attr := func(name string) string {
				for _, a := range t.Attr {
					if a.Name.Local == name || strings.EqualFold(a.Name.Local, name) {
						return a.Value
					}
				}
				return ""
			}
			switch t.Name.Local {
			case "manifest":
				if pkg == "" {
					pkg = attr("package")
					res.Package = pkg
				}
			case "activity", "activity-alias", "service", "receiver", "provider":
				cur = &IntentTarget{
					Component: attr("name"), Type: t.Name.Local, Exported: attr("exported") == "true",
					Permission: attr("permission"),
				}
				if cur.Component == "" {
					cur.Component = attr("targetActivity")
				}
			case "data":
				if cur != nil {
					if s := attr("scheme"); s != "" {
						cur.Schemes = appendUnique(cur.Schemes, s)
					}
					if h := attr("host"); h != "" {
						cur.Hosts = appendUnique(cur.Hosts, h)
					}
				}
			case "action":
				if cur != nil && attr("name") != "" {
					cur.Actions = appendUnique(cur.Actions, attr("name"))
				}
			case "category":
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if t.Name.Local == "data" {
			}
			if t.Name.Local == "activity" || t.Name.Local == "activity-alias" || t.Name.Local == "service" || t.Name.Local == "receiver" || t.Name.Local == "provider" {
				if cur != nil {
					if cur.Exported {
						comp := cur.Component
						if res.Package != "" && !strings.HasPrefix(comp, ".") && !strings.Contains(comp, "/") {
							// leave fully-qualified component as-is
						} else if res.Package != "" {
							comp = res.Package + "/" + comp
						}
						if cur.Type == "activity" || cur.Type == "activity-alias" {
							if comp != "" {
								cur.Commands = append(cur.Commands, "adb shell am start -n "+comp)
							}
							for _, act := range cur.Actions {
								if len(cur.Schemes) > 0 && len(cur.Hosts) > 0 {
									for _, scheme := range cur.Schemes {
										uri := scheme + "://" + cur.Hosts[0] + "/test"
										cur.Commands = append(cur.Commands, fmt.Sprintf("adb shell am start -a %s -d '%s'", act, uri))
									}
								} else {
									cur.Commands = append(cur.Commands, "adb shell am start -a "+act)
								}
							}
						} else if cur.Type == "service" {
							cur.Commands = append(cur.Commands, "adb shell am startservice -n "+comp)
						} else if cur.Type == "receiver" {
							cur.Commands = append(cur.Commands, "adb shell am broadcast -n "+comp)
						}
						res.Components = append(res.Components, *cur)
						res.Findings = append(res.Findings, fmt.Sprintf("exported %s: %s", cur.Type, cur.Component))
					}
					cur = nil
				}
			}
		}
	}
	sort.Slice(res.Components, func(i, j int) bool { return res.Components[i].Component < res.Components[j].Component })
	return res
}

// IOSAuditResult summarizes Info.plist URL schemes and ATS posture.
type IOSAuditResult struct {
	BundleID        string   `json:"bundle_id,omitempty"`
	URLSchemes      []string `json:"url_schemes,omitempty"`
	QueriesSchemes  []string `json:"queries_schemes,omitempty"`
	ArbitraryLoads  bool     `json:"arbitrary_loads"`
	LocalNetworking bool     `json:"allows_local_networking"`
	Commands        []string `json:"commands,omitempty"`
	Findings        []string `json:"findings,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// AuditIOSPlist parses an XML Info.plist for CFBundleURLSchemes and
// NSAppTransportSecurity weaknesses.
func AuditIOSPlist(plistXML []byte) IOSAuditResult {
	res := IOSAuditResult{}
	var keyStack []string
	var pendingKey string
	var currentKey string
	dec := xml.NewDecoder(strings.NewReader(string(plistXML)))
	for {
		tok, err := dec.Token()
		if err != nil {
			if err != io.EOF && res.Error == "" {
				res.Error = err.Error()
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			keyStack = append(keyStack, t.Name.Local)
			if t.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &t); err == nil {
					pendingKey = k
					currentKey = k
				}
				continue
			}
			parent := ""
			if len(keyStack) >= 2 {
				parent = keyStack[len(keyStack)-2]
			}
			_ = parent
			switch t.Name.Local {
			case "string":
				var val string
				if err := dec.DecodeElement(&val, &t); err == nil {
					switch pendingKey {
					case "CFBundleIdentifier":
						res.BundleID = val
					case "CFBundleURLSchemes":
						res.URLSchemes = appendUnique(res.URLSchemes, val)
						res.Commands = append(res.Commands, fmt.Sprintf("xcrun simctl openurl booted '%s://test/path?x=1'", val))
					case "LSApplicationQueriesSchemes":
						res.QueriesSchemes = appendUnique(res.QueriesSchemes, val)
					}
					pendingKey = ""
				}
			case "true":
				switch pendingKey {
				case "NSAllowsArbitraryLoads":
					res.ArbitraryLoads = true
				case "NSAllowsLocalNetworking":
					res.LocalNetworking = true
				}
				pendingKey = ""
			case "false":
				if pendingKey == "NSAllowsArbitraryLoads" {
					res.ArbitraryLoads = false
				}
				pendingKey = ""
			}
		case xml.EndElement:
			if len(keyStack) > 0 {
				keyStack = keyStack[:len(keyStack)-1]
			}
			// raw key tracking done on DecodeElement
			_ = currentKey
		}
	}
	if res.ArbitraryLoads {
		res.Findings = append(res.Findings, "NSAllowsArbitraryLoads=true (ATS disabled globally; clethreatxt HTTP allowed)")
	}
	for _, s := range res.URLSchemes {
		res.Findings = append(res.Findings, "custom URL scheme registered: "+s+" — test deep-link parameter injection and auth state reuse")
	}
	if res.LocalNetworking {
		res.Findings = append(res.Findings, "NSAllowsLocalNetworking=true (local-network clethreatxt permitted)")
	}
	return res
}

// ElectronAuditResult reports Electron renderer hardening observations.
type ElectronAuditResult struct {
	Name       string   `json:"name,omitempty"`
	Version    string   `json:"version,omitempty"`
	Main       string   `json:"main,omitempty"`
	Findings   []string `json:"findings,omitempty"`
	ExposedIPC []string `json:"exposed_ipc,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// AuditElectron inspects package.json, main-process source and preload source
// for Node integration, context isolation and IPC exposure issues.
func AuditElectron(packageJSON []byte, sources ...string) ElectronAuditResult {
	res := ElectronAuditResult{}
	if len(packageJSON) > 0 {
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Main    string `json:"main"`
		}
		if err := json.Unmarshal(packageJSON, &pkg); err != nil {
			res.Error = "invalid package.json: " + err.Error()
			return res
		}
		res.Name, res.Version, res.Main = pkg.Name, pkg.Version, pkg.Main
	}
	var joined strings.Builder
	for _, src := range sources {
		joined.WriteString(src)
		joined.WriteByte('\n')
	}
	all := joined.String()
	low := strings.ToLower(all)
	checks := []struct {
		needle  string
		ok      bool // true => good/hardened
		finding string
	}{
		{"nodeintegration: true", false, "BrowserWindow enables nodeIntegration (renderer gets Node APIs)"},
		{"nodeintegration:true", false, "BrowserWindow enables nodeIntegration (renderer gets Node APIs)"},
		{"contextisolation: false", false, "BrowserWindow disables contextIsolation"},
		{"contextisolation:false", false, "BrowserWindow disables contextIsolation"},
		{"sandbox: false", false, "BrowserWindow disables sandbox"},
		{"sandbox:false", false, "BrowserWindow disables sandbox"},
		{"websecurity: false", false, "webPreferences disables webSecurity (same-origin policy bypass)"},
		{"websecurity:false", false, "webPreferences disables webSecurity (same-origin policy bypass)"},
		{"enableremotemodule: true", false, "legacy remote module enabled"},
	}
	for _, c := range checks {
		if strings.Contains(low, c.needle) {
			res.Findings = appendUnique(res.Findings, c.finding)
		}
	}
	if strings.Contains(all, "shell.openExternal") {
		res.Findings = appendUnique(res.Findings, "shell.openExternal usage requires URL scheme validation (open-redirect/command surface)")
	}
	if strings.Contains(all, "child_process") && strings.Contains(all, "ipcMain") {
		res.Findings = appendUnique(res.Findings, "main-process child_process reachable from IPC — verify ipcMain handlers validate sender and arguments")
	}
	if strings.Contains(all, "contextBridge.exposeInMainWorld") {
		for _, fn := range extractExposedIPC(all) {
			res.ExposedIPC = appendUniqueString(res.ExposedIPC, fn)
		}
		if len(res.ExposedIPC) > 0 {
			res.Findings = appendUnique(res.Findings, "contextBridge exposes IPC channels to renderer: "+strings.Join(res.ExposedIPC, ", "))
		}
	} else if strings.Contains(low, "nodeintegration: true") || strings.Contains(low, "nodeintegration:true") {
		res.Findings = appendUnique(res.Findings, "preload/contextBridge exposure not detected while nodeIntegration is enabled")
	}
	if strings.Contains(low, "ipcrenderer.send") || strings.Contains(low, "ipcrenderer.invoke") {
		res.Findings = appendUnique(res.Findings, "renderer calls ipcRenderer channels — test arbitrary channel/argument injection")
	}
	return res
}

func extractExposedIPC(s string) []string {
	var out []string
	for _, needle := range []string{"invoke(", "send(", "sendSync("} {
		idx := 0
		for {
			i := strings.Index(s[idx:], needle)
			if i < 0 {
				break
			}
			i += idx
			lineStart := strings.LastIndex(s[:i], "\n") + 1
			line := strings.TrimSpace(s[lineStart:i])
			if line != "" {
				if j := strings.IndexAny(line, ":"); j >= 0 {
					line = strings.TrimSpace(line[j+1:])
				}
				out = append(out, strings.TrimSpace(line))
			}
			idx = i + len(needle)
		}
	}
	if len(out) == 0 {
		return []string{"exposed API detected"}
	}
	return out[:minInt(len(out), 10)]
}

func appendUnique(xs []string, add string) []string {
	for _, x := range xs {
		if x == add {
			return xs
		}
	}
	return append(xs, add)
}

func appendUniqueString(xs []string, add string) []string { return appendUnique(xs, add) }
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
