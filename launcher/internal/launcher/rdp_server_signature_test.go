package launcher

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

func launchPayloadForProfileTest() payload.LaunchPayload {
	return payload.LaunchPayload{
		ResourceID:   "0f9d2c5e-7b1a-4c33-9d1e-5a2b6c7d8e9f",
		ResourceType: "rdp",
		Target:       "console.coketown.invalid",
		Metadata:     map[string]interface{}{"connectionName": "Coketown console"},
	}
}

// metadataFromJSON gives metadata the shape it has after a launch payload was
// decoded: lists arrive as []interface{}.
func metadataFromJSON(t *testing.T, text string) map[string]interface{} {
	t.Helper()
	var metadata map[string]interface{}
	if err := json.Unmarshal([]byte(text), &metadata); err != nil {
		t.Fatal(err)
	}
	return metadata
}

func signedPayloadJSON(t *testing.T, signed []string, appended []string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"rdpSignedLines": signed, "rdpSignatureLines": appended})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The lines a workspace signs: the backend pins the same text in
// backend/internal/resources/launch_rdp_test.go.
func TestRDPConnectionLines(t *testing.T) {
	direct := []string{
		"full address:s:console.coketown.invalid:3390",
		"prompt for credentials:i:0",
		"promptcredentialonce:i:1",
		"negotiate security layer:i:1",
		"enablecredsspsupport:i:1",
		"authentication level:i:0",
	}
	if got := rdpConnectionLines("console.coketown.invalid", "3390", ""); !slices.Equal(got, direct) {
		t.Errorf("direct connection:\n got %q\nwant %q", got, direct)
	}
	viaGateway := append(slices.Clone(direct),
		"gatewayhostname:s:gateway.coketown.invalid",
		"gatewayusagemethod:i:1",
		"gatewaycredentialssource:i:0",
		"gatewayprofileusagemethod:i:1",
	)
	if got := rdpConnectionLines("console.coketown.invalid", "3390", "gateway.coketown.invalid"); !slices.Equal(got, viaGateway) {
		t.Errorf("gateway connection:\n got %q\nwant %q", got, viaGateway)
	}

	// A whole profile starts with exactly those lines.
	profile := buildRDPProfileLines(" console.coketown.invalid ", "3390", map[string]interface{}{"connectionGatewayHost": "gateway.coketown.invalid"}, "operator", "COKETOWN")
	if len(profile) <= len(viaGateway) || !slices.Equal(profile[:len(viaGateway)], viaGateway) {
		t.Errorf("profile does not start with the connection lines: %q", profile)
	}
	for _, line := range profile[len(viaGateway):] {
		for _, signed := range []string{"full address", "gateway", "authentication level", "enablecredsspsupport", "prompt"} {
			if strings.HasPrefix(line, signed) {
				t.Errorf("connection setting %q outside the connection lines", line)
			}
		}
	}
}

func TestServerRDPSignature(t *testing.T) {
	lines := rdpConnectionLines("console.coketown.invalid", "3390", "")
	good := []string{"alternate " + lines[0], "signscope:s:Full Address,Alternate Full Address,Prompt For Credentials", "signature:s:AQABAAEAAAA=  QUJD  "}

	appended, err := serverRDPSignature(metadataFromJSON(t, signedPayloadJSON(t, lines, good)), lines)
	if err != nil || !slices.Equal(appended, good) {
		t.Fatalf("a signature over the launcher's own lines was not taken: %q, %v", appended, err)
	}

	// A workspace that does not sign sends neither list: no signature, no error.
	if appended, err := serverRDPSignature(map[string]interface{}{"rdpSigningEnabled": true}, lines); appended != nil || err != nil {
		t.Fatalf("no signature sent: got %q, %v", appended, err)
	}

	withDrives := append(slices.Clone(lines), "drivestoredirect:s:*")
	otherHost := slices.Clone(lines)
	otherHost[0] = "full address:s:elsewhere.invalid:3389"
	refused := map[string]string{
		"a setting the launcher does not write": signedPayloadJSON(t, withDrives, good),
		"another address":                       signedPayloadJSON(t, otherHost, []string{"alternate " + otherHost[0], good[1], good[2]}),
		"fewer lines than the launcher writes":  signedPayloadJSON(t, lines[:3], good),
		"signature without signed lines":        `{"rdpSignatureLines": ["a","b","c"]}`,
		"signed lines without a signature":      signedPayloadJSON(t, lines, nil),
		"an extra line":                         signedPayloadJSON(t, lines, append(slices.Clone(good), "drivestoredirect:s:*")),
		"alternate address of another host":     signedPayloadJSON(t, lines, []string{"alternate full address:s:elsewhere.invalid:3389", good[1], good[2]}),
		"line break in the signscope":           signedPayloadJSON(t, lines, []string{good[0], "signscope:s:Full Address\r\ndrivestoredirect:s:*", good[2]}),
		"line break in the signature":           signedPayloadJSON(t, lines, []string{good[0], good[1], "signature:s:AQAB\r\nalternate shell:s:cmd.exe"}),
		"lines in the wrong order":              signedPayloadJSON(t, lines, []string{good[1], good[0], good[2]}),
		"a list that is not text":               `{"rdpSignedLines": [1, 2], "rdpSignatureLines": ["a","b","c"]}`,
	}
	for name, text := range refused {
		if appended, err := serverRDPSignature(metadataFromJSON(t, text), lines); err == nil || appended != nil {
			t.Errorf("%s: taken as a signature (%q)", name, appended)
		}
	}
}

// The file the launcher writes has to be, byte for byte, what rdpsign.exe
// would have left for the same lines.
func TestEncodeSignedRDPProfileMatchesWindows(t *testing.T) {
	const path = "testdata/gateway.signed-by-windows.rdp"
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text, err := readRDPProfileText(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) < 4 || !strings.HasPrefix(lines[len(lines)-1], "signature:s:") {
		t.Fatalf("unexpected test file: %d lines", len(lines))
	}
	if got := encodeSignedRDPProfile(lines); !bytes.Equal(got, want) {
		t.Fatalf("layout differs from rdpsign.exe: %d bytes, want %d", len(got), len(want))
	}

	// What rdpsign.exe appended passes the checks made on a workspace's lines.
	appended := lines[len(lines)-3:]
	if !strings.HasPrefix(appended[0], "alternate full address:s:") || !rdpSignScopeLine.MatchString(appended[1]) || !rdpSignatureLine.MatchString(appended[2]) {
		t.Errorf("lines appended by rdpsign.exe would be refused: %q", appended[:2])
	}
}

func TestWriteServerSignedRDPProfileRewritesOnlyOnChange(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	item := launchPayloadForProfileTest()
	lines := []string{"full address:s:console.coketown.invalid:3390", "signature:s:AQAB  "}

	path, err := writeServerSignedRDPProfile(item, lines)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rdpProfileSignerThumbprintPath(path), []byte("AB"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writeServerSignedRDPProfile(item, lines); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rdpProfileSignerThumbprintPath(path)); err != nil {
		t.Error("an unchanged profile was written again")
	}
	if again, _ := os.Stat(path); again == nil || !again.ModTime().Equal(first.ModTime()) {
		t.Error("an unchanged profile got a new modification time")
	}

	if _, err := writeServerSignedRDPProfile(item, append(lines, "signscope:s:Full Address")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rdpProfileSignerThumbprintPath(path)); !os.IsNotExist(err) {
		t.Error("the marker of a locally signed profile outlived the rewrite")
	}
	if text, _ := readRDPProfileText(path); !rdpProfileHasSignature(text) || !strings.Contains(text, "signscope:s:Full Address") {
		t.Errorf("rewritten profile reads as %q", text)
	}
}

func TestRemoveCertificatesWithKeyScriptRefusesAQuote(t *testing.T) {
	if script := removeCertificatesWithKeyScript(managedRDPPublisherSubject); !strings.Contains(script, "'"+managedRDPPublisherSubject+"'") || !strings.Contains(script, "-DeleteKey") {
		t.Errorf("script: %s", script)
	}
	if script := removeCertificatesWithKeyScript("CN=x' ; Remove-Item C:\\ '"); script != "exit 1" {
		t.Errorf("a subject with a quote made it into the script: %s", script)
	}
}
