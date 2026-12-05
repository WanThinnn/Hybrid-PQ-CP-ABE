package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultBuildRequiresPIEAndExternalFullRelro(t *testing.T) {
	args := strings.Join(vaultBuildArgs("candidate"), " ")
	for _, flag := range []string{"-buildmode=pie", "-linkmode=external", "-z,relro,-z,now,-z,noexecstack"} {
		if !strings.Contains(args, flag) {
			t.Fatalf("missing hardening %s: %s", flag, args)
		}
	}
}

func fixtureFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestPluginReusePreservesArtifactsAndDoesNotCompile(t *testing.T) {
	root := t.TempDir()
	native := filepath.Join(root, "core.so")
	plugin := filepath.Join(root, "vault-plugin-abe")
	fixtureFile(t, native, "native-v1")
	builds := 0
	compile := func() error { builds++; fixtureFile(t, plugin, "plugin-v1"); return nil }
	if err := preparePlugin(native, plugin, "inputs-v1", false, compile); err != nil {
		t.Fatal(err)
	}
	runtimeFile := filepath.Join(root, "libhybrid-pq-cp-abe.so")
	before, _ := os.Stat(runtimeFile)
	pluginBefore, _ := os.Stat(plugin)
	for _, testOnly := range []bool{false, true, true, false} {
		if err := preparePlugin(native, plugin, "inputs-v1", testOnly, compile); err != nil {
			t.Fatal(err)
		}
	}
	if builds != 1 {
		t.Fatalf("compiled %d times", builds)
	}
	after, _ := os.Stat(runtimeFile)
	pluginAfter, _ := os.Stat(plugin)
	if !before.ModTime().Equal(after.ModTime()) || !pluginBefore.ModTime().Equal(pluginAfter.ModTime()) {
		t.Fatal("cache hit changed artifact timestamps")
	}
}

func TestTestsNeverRepairOrBuildMissingStaleArtifacts(t *testing.T) {
	for _, change := range []string{"missing", "input", "native", "plugin", "runtime"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			native := filepath.Join(root, "core.so")
			plugin := filepath.Join(root, "vault-plugin-abe")
			fixtureFile(t, native, "native-v1")
			if change != "missing" {
				if err := preparePlugin(native, plugin, "v1", false, func() error { fixtureFile(t, plugin, "plugin-v1"); return nil }); err != nil {
					t.Fatal(err)
				}
			}
			inputs := "v1"
			switch change {
			case "input":
				inputs = "v2"
			case "native":
				fixtureFile(t, native, "native-v2")
			case "plugin":
				fixtureFile(t, plugin, "tampered")
			case "runtime":
				fixtureFile(t, filepath.Join(root, "libhybrid-pq-cp-abe.so"), "tampered")
			}
			called := false
			if err := preparePlugin(native, plugin, inputs, true, func() error { called = true; return nil }); err == nil {
				t.Fatal("accepted missing/stale artifacts")
			}
			if called {
				t.Fatal("test triggered compilation")
			}
		})
	}
}

func TestPluginFingerprintUsesSourcesNotTestsOrNotices(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "plugin/authority/route.go")
	fixtureFile(t, source, "source-v1")
	fixtureFile(t, filepath.Join(root, "go.mod"), "module-v1")
	original, err := pluginFingerprint(root, "abi-v1", "toolchain-v1")
	if err != nil {
		t.Fatal(err)
	}
	fixtureFile(t, filepath.Join(root, "plugin/authority/route_test.go"), "test-v1")
	fixtureFile(t, filepath.Join(root, "THIRD_PARTY_LICENSES.txt"), "notices-v1")
	same, _ := pluginFingerprint(root, "abi-v1", "toolchain-v1")
	if same != original {
		t.Fatal("test/notice edits invalidated plugin")
	}
	for _, v := range []struct{ abi, tool string }{{"abi-v2", "toolchain-v1"}, {"abi-v1", "toolchain-v2"}} {
		changed, _ := pluginFingerprint(root, v.abi, v.tool)
		if changed == original {
			t.Fatal("ABI/toolchain change ignored")
		}
	}
	fixtureFile(t, source, "source-v2")
	changed, _ := pluginFingerprint(root, "abi-v1", "toolchain-v1")
	if changed == original {
		t.Fatal("source change ignored")
	}
}

func TestFailedRebuildKeepsPreviousRuntimeAndRecord(t *testing.T) {
	root := t.TempDir()
	native := filepath.Join(root, "core.so")
	plugin := filepath.Join(root, "vault-plugin-abe")
	fixtureFile(t, native, "native-v1")
	if err := preparePlugin(native, plugin, "v1", false, func() error { fixtureFile(t, plugin, "plugin-v1"); return nil }); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(plugin + ".build.json")
	fixtureFile(t, native, "native-v2")
	if err := preparePlugin(native, plugin, "v2", false, func() error { return errors.New("build failed") }); err == nil {
		t.Fatal("lost compiler error")
	}
	after, _ := os.ReadFile(plugin + ".build.json")
	runtime, _ := os.ReadFile(filepath.Join(root, "libhybrid-pq-cp-abe.so"))
	if string(before) != string(after) || string(runtime) != "native-v1" {
		t.Fatal("failed build replaced previous record/runtime")
	}
}
