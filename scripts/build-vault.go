// Run from the repository root through make vault or make test-vault.
// The plugin consumes the public C ABI; no crypto source or archives are copied.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, "vault:", err)
		os.Exit(1)
	}
}

func build() error {
	tests := flag.Bool("test", false, "test matching prebuilt artifacts; never build the native SDK or plugin")
	flag.Parse()
	if runtime.GOOS != "linux" {
		return fmt.Errorf("run this build inside Linux with the native toolchain")
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	const platform, library, executable = "linux", "libhybrid-pq-cp-abe.so", "vault-plugin-abe"
	module := filepath.Join(root, "plugins", "vault", "vault-plugin-abe")
	output := filepath.Join(root, "build", "artifacts", platform, "vault")
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	native := filepath.Join(root, "lib", library)
	inputs, err := filepath.Glob(filepath.Join(root, "include", "hybrid_pq_cp_abe", "*.h"))
	if err != nil {
		return err
	}
	inputs = append(inputs, native)
	hash := sha256.New()
	for _, path := range inputs {
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("%w; run make shared first", err)
		}
		_, copyErr := io.Copy(hash, file)
		file.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	// Go's cache does not track external headers/libraries. A content-derived
	// C flag invalidates CGO only when the native ABI or library actually changes.
	identity := hex.EncodeToString(hash.Sum(nil))
	env := os.Environ()
	versionFile := os.Getenv("VERSION_FILE")
	if versionFile == "" {
		versionFile = "VERSION"
	}
	if !filepath.IsAbs(versionFile) {
		versionFile = filepath.Join(root, versionFile)
	}
	env = replaceEnv(env, "VERSION_FILE", versionFile)
	env = replaceEnv(env, "CGO_ENABLED", "1")
	env = replaceEnv(env, "CGO_CFLAGS", strings.TrimSpace(os.Getenv("CGO_CFLAGS")+" -fstack-protector-strong -fPIE -DHCPABE_VAULT_NATIVE_"+identity))
	env = replaceEnv(env, "PATH", output+string(os.PathListSeparator)+os.Getenv("PATH"))
	env = replaceEnv(env, "LD_LIBRARY_PATH", output+":"+os.Getenv("LD_LIBRARY_PATH"))
	command := func(args ...string) error {
		cmd := exec.Command("go", args...)
		cmd.Dir, cmd.Env = module, env
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	toolEnv := exec.Command("go", "env", "-json", "GOVERSION", "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOFLAGS", "GOEXPERIMENT", "GOTOOLCHAIN", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS", "CC", "CXX")
	toolEnv.Dir, toolEnv.Env = module, env
	configuration, err := toolEnv.Output()
	if err != nil {
		return fmt.Errorf("resolve Vault Go toolchain: %w", err)
	}
	helperHash, err := fileHash(filepath.Join(root, "scripts/build-vault.go"))
	if err != nil {
		return err
	}
	pluginIdentity, err := pluginFingerprint(module, identity, string(configuration)+helperHash)
	if err != nil {
		return err
	}
	plugin := filepath.Join(output, executable)
	if err := preparePlugin(native, plugin, pluginIdentity, *tests, func() error {
		return command(vaultBuildArgs(plugin)...)
	}); err != nil {
		return err
	}
	fmt.Println("Vault plugin:", filepath.Join(output, executable))
	fmt.Println("Native ABI fingerprint:", identity)
	if *tests {
		return command("test", "-buildvcs=false", "-timeout=20m", "-count=1", "-v", "./...")
	}
	return nil
}

func vaultBuildArgs(plugin string) []string {
	return []string{"build", "-buildvcs=false", "-trimpath", "-buildmode=pie",
		"-ldflags=-linkmode=external -extldflags=-Wl,-z,relro,-z,now,-z,noexecstack",
		"-o", plugin, "./cmd/vault-plugin-abe"}
}

func replaceEnv(env []string, key, value string) []string {
	result := make([]string, 0, len(env)+1)
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(name, key) {
			result = append(result, entry)
		}
	}
	return append(result, key+"="+value)
}

func copyFile(source, destination string) error {
	if left, err := fileHash(source); err == nil {
		if right, err := fileHash(destination); err == nil && left == right {
			return nil
		}
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.CreateTemp(filepath.Dir(destination), ".vault-runtime-")
	if err != nil {
		return err
	}
	temporary := output.Name()
	defer os.Remove(temporary)
	_, err = io.Copy(output, input)
	if err == nil {
		err = output.Chmod(0644)
	}
	closeErr := output.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temporary, destination)
}

type pluginRecord struct {
	Inputs  string
	Plugin  string
	Runtime string
}

func fileHash(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func pluginFingerprint(module, abi, configuration string) (string, error) {
	var inputs []string
	err := filepath.WalkDir(module, func(path string, item os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.IsDir() {
			if item.Name() == ".git" || item.Name() == "target" || item.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		ext := filepath.Ext(path)
		if ext == ".go" || ext == ".h" || ext == ".c" || ext == ".s" || ext == ".syso" || item.Name() == "go.mod" || item.Name() == "go.sum" {
			inputs = append(inputs, path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(inputs)
	hash := sha256.New()
	fmt.Fprintf(hash, "vault-cache-v1\x00%s\x00%s\x00", abi, configuration)
	for _, path := range inputs {
		digest, err := fileHash(path)
		if err != nil {
			return "", err
		}
		relative, _ := filepath.Rel(module, path)
		fmt.Fprintf(hash, "%s\x00%s\x00", filepath.ToSlash(relative), digest)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Tests only validate/reuse artifacts. A cache miss never silently rebuilds.
func preparePlugin(native, plugin, identity string, testOnly bool, compile func() error) error {
	runtimeFile := filepath.Join(filepath.Dir(plugin), "libhybrid-pq-cp-abe.so")
	stamp := plugin + ".build.json"
	runtimeHash, err := fileHash(native)
	if err != nil {
		return err
	}
	var record pluginRecord
	content, readErr := os.ReadFile(stamp)
	pluginHash, pluginErr := fileHash(plugin)
	stagedHash, stagedErr := fileHash(runtimeFile)
	current := readErr == nil && json.Unmarshal(content, &record) == nil && pluginErr == nil && stagedErr == nil && record.Inputs == identity && record.Plugin == pluginHash && record.Runtime == runtimeHash && stagedHash == runtimeHash
	if current {
		fmt.Println("Vault plugin: cached (inputs and artifacts unchanged)")
		return nil
	}
	if testOnly {
		return fmt.Errorf("Vault artifacts are missing, stale or modified; run 'make vault' after a successful native 'make' before 'make test-vault'")
	}
	if err = compile(); err != nil {
		return err
	}
	if err = copyFile(native, runtimeFile); err != nil {
		return err
	}
	pluginHash, err = fileHash(plugin)
	if err != nil {
		return err
	}
	content, err = json.Marshal(pluginRecord{identity, pluginHash, runtimeHash})
	if err != nil {
		return err
	}
	return os.WriteFile(stamp, append(content, '\n'), 0644)
}
