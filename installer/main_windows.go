// Windows per-user installer. No admin, registry changes, auto-start, or networking.
package main

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

//go:embed payload.exe LICENSE THIRD-PARTY-NOTICES.txt GO-LICENSE.txt README.md
var payload embed.FS
var box = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")

func message(text string, kind uintptr) uintptr {
	a, _ := syscall.UTF16PtrFromString(text)
	b, _ := syscall.UTF16PtrFromString("VargaTech PoolPilot 0.2.0 Setup")
	r, _, _ := box.Call(0, uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)), kind)
	return r
}
func atomic(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".poolpilot-setup-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(name, path)
}
func main() {
	local, roam := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	if !filepath.IsAbs(local) || !filepath.IsAbs(roam) {
		message("User data folder not found. / Benutzerordner nicht gefunden.", 0x10)
		return
	}
	target := filepath.Join(local, "Programs", "VargaTech PoolPilot")
	menu := filepath.Join(roam, "Microsoft", "Windows", "Start Menu", "Programs")
	prompt := "Install PoolPilot for this Windows user only?\nPoolPilot is free and open source. Miner changes require separate explicit confirmation. Close any running PoolPilot first.\n\nPoolPilot nur für diesen Benutzer installieren? Laufende Instanz bitte schließen.\n\n" + target
	if message(prompt, 0x24) != 6 {
		return
	}
	if e := os.MkdirAll(target, 0755); e != nil {
		message("Installation failed / Installation fehlgeschlagen: folder.", 0x10)
		return
	}
	data, e := payload.ReadFile("payload.exe")
	if e != nil {
		message("Invalid installer payload.", 0x10)
		return
	}
	sum := sha256.Sum256(data)
	if e = atomic(filepath.Join(target, "PoolPilot.exe"), data); e != nil {
		message("Cannot replace PoolPilot.exe. Close PoolPilot and retry. / PoolPilot bitte schließen.", 0x10)
		return
	}
	for _, name := range []string{"LICENSE", "THIRD-PARTY-NOTICES.txt", "GO-LICENSE.txt", "README.md"} {
		b, e := payload.ReadFile(name)
		if e != nil || atomic(filepath.Join(target, name), b) != nil {
			message("Installed application, but a documentation file could not be copied.", 0x30)
			return
		}
	}
	var menuErr error
	if e = os.MkdirAll(menu, 0755); e == nil {
		shortcut := []byte("@echo off\r\nstart \"\" \"%LOCALAPPDATA%\\Programs\\VargaTech PoolPilot\\PoolPilot.exe\"\r\n")
		menuErr = atomic(filepath.Join(menu, "VargaTech PoolPilot.cmd"), shortcut)
	} else {
		menuErr = e
	}
	uninstall := []byte(`@echo off
setlocal
choice /M "Remove PoolPilot / PoolPilot entfernen"
if errorlevel 2 exit /b 1
set "D=%LOCALAPPDATA%\Programs\VargaTech PoolPilot"
set "L=%APPDATA%\Microsoft\Windows\Start Menu\Programs\VargaTech PoolPilot.cmd"
if exist "%D%\PoolPilot.exe" del /q "%D%\PoolPilot.exe"
if exist "%D%\PoolPilot.exe" goto failed
for %%F in (LICENSE THIRD-PARTY-NOTICES.txt GO-LICENSE.txt README.md) do if exist "%D%\%%F" del /q "%D%\%%F"
for %%F in (LICENSE THIRD-PARTY-NOTICES.txt GO-LICENSE.txt README.md) do if exist "%D%\%%F" goto failed
if exist "%L%" del /q "%L%"
if exist "%L%" goto failed
echo PoolPilot program and shortcut removed / Programm und Verknuepfung entfernt.
echo Any unrelated files are kept / Andere Dateien bleiben erhalten.
pause
del /q "%~f0" & rmdir "%D%" 2>nul
exit /b 0
:failed
echo Uninstall incomplete. Close PoolPilot and retry / PoolPilot schliessen und erneut versuchen.
pause
exit /b 1
`)
	uninstall = []byte(strings.ReplaceAll(string(uninstall), "\n", "\r\n"))
	uninstallErr := atomic(filepath.Join(target, "Uninstall.cmd"), uninstall)
	if menuErr != nil || uninstallErr != nil {
		message(fmt.Sprintf("PoolPilot.exe installed / Programm installiert. Some shortcuts or the uninstaller could not be created. / Verknüpfung oder Deinstallationsdatei fehlt.\nStart or remove the app manually in:\n%s\nSHA-256: %x", target, sum), 0x30)
		return
	}
	message(fmt.Sprintf("Installation complete / Installation abgeschlossen.\nStart: VargaTech PoolPilot (Start menu)\n\nPortable program SHA-256:\n%x\n\nNo admin or auto-start / Kein Administrator oder Autostart.", sum), 0x40)
}
