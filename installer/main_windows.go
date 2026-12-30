// Windows per-user installer. No admin, registry changes, auto-start, or networking.
package main

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

//go:embed payload.exe LICENSE THIRD-PARTY-NOTICES.txt GO-LICENSE.txt README.md
var payload embed.FS
var box = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")

func message(text string, kind uintptr) uintptr {
	a, _ := syscall.UTF16PtrFromString(text)
	b, _ := syscall.UTF16PtrFromString("VargaTech PoolPilot 0.1.0 Setup")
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
	prompt := "Install PoolPilot for this Windows user only?\nPoolPilot is free, open source and read-only. Close any running PoolPilot first.\n\nPoolPilot nur für diesen Benutzer installieren? Laufende Instanz bitte schließen.\n\n" + target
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
	} else { menuErr=e }
	uninstall := []byte("@echo off\r\nchoice /M \"Remove PoolPilot / PoolPilot entfernen\"\r\nif errorlevel 2 exit /b\r\nset \"D=%LOCALAPPDATA%\\Programs\\VargaTech PoolPilot\"\r\ndel /q \"%D%\\PoolPilot.exe\" \"%D%\\LICENSE\" \"%D%\\THIRD-PARTY-NOTICES.txt\" \"%D%\\GO-LICENSE.txt\" \"%D%\\README.md\" 2>nul\r\ndel /q \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\VargaTech PoolPilot.cmd\" 2>nul\r\necho Remove this folder manually if desired. / Ordner bei Bedarf manuell entfernen.\r\npause\r\n")
	uninstallErr := atomic(filepath.Join(target, "Uninstall.cmd"), uninstall)
 if menuErr!=nil || uninstallErr!=nil {message(fmt.Sprintf("PoolPilot.exe installed / Programm installiert. Some shortcuts or the uninstaller could not be created. / Verknüpfung oder Deinstallationsdatei fehlt.\nStart or remove the app manually in:\n%s\nSHA-256: %x",target,sum),0x30);return}
	message(fmt.Sprintf("Installation complete / Installation abgeschlossen.\nStart: VargaTech PoolPilot (Start menu)\n\nPortable program SHA-256:\n%x\n\nNo admin or auto-start / Kein Administrator oder Autostart.", sum), 0x40)
}
