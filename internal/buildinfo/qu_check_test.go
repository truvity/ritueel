package buildinfo_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
)

// The one rule of the member ritueel of a plan and of a report, each side of each limit. The names start with qu.
func TestQuProgramCheck(t *testing.T) {
	good := buildinfo.Program{Version: "v1.2.3-rc.1+build_5", OSArch: "linux/amd64", SHA256: strings.Repeat("0f", 32)}
	if err := good.Check(); err != nil {
		t.Fatalf("the program that is as it must be: %v", err)
	}
	cases := map[string]func(p *buildinfo.Program){
		"an empty version":                     func(p *buildinfo.Program) { p.Version = "" },
		"a version of 129 characters":          func(p *buildinfo.Program) { p.Version = strings.Repeat("v", buildinfo.MaxVersionBytes+1) },
		"a version with a space":               func(p *buildinfo.Program) { p.Version = "v 1" },
		"a version with a slash":               func(p *buildinfo.Program) { p.Version = "v1/2" },
		"a version with a control character":   func(p *buildinfo.Program) { p.Version = "v1\x1b" },
		"a version with a letter beyond ASCII": func(p *buildinfo.Program) { p.Version = "v1é" },
		"a system with no architecture":        func(p *buildinfo.Program) { p.OSArch = "linux" },
		"an architecture with a slash":         func(p *buildinfo.Program) { p.OSArch = "linux/amd64/x" },
		"a system in capitals":                 func(p *buildinfo.Program) { p.OSArch = "Linux/amd64" },
		"a system with a hyphen":               func(p *buildinfo.Program) { p.OSArch = "li-nux/amd64" },
		"a system of 33 characters":            func(p *buildinfo.Program) { p.OSArch = strings.Repeat("l", 33) + "/amd64" },
		"an empty architecture":                func(p *buildinfo.Program) { p.OSArch = "linux/" },
		"an empty system":                      func(p *buildinfo.Program) { p.OSArch = "/amd64" },
		"a digest of 63 characters":            func(p *buildinfo.Program) { p.SHA256 = strings.Repeat("a", 63) },
		"a digest of 65 characters":            func(p *buildinfo.Program) { p.SHA256 = strings.Repeat("a", 65) },
		"a digest in capitals":                 func(p *buildinfo.Program) { p.SHA256 = strings.Repeat("A", 64) },
		"a digest with a letter beyond f":      func(p *buildinfo.Program) { p.SHA256 = strings.Repeat("g", 64) },
		"an empty digest":                      func(p *buildinfo.Program) { p.SHA256 = "" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			p := good
			edit(&p)
			if err := p.Check(); err == nil {
				t.Errorf("%+v is accepted", p)
			}
		})
	}
	for name, edit := range map[string]func(p *buildinfo.Program){
		"a version of 128 characters":  func(p *buildinfo.Program) { p.Version = strings.Repeat("v", buildinfo.MaxVersionBytes) },
		"a system of 32 characters":    func(p *buildinfo.Program) { p.OSArch = strings.Repeat("l", 32) + "/" + strings.Repeat("9", 32) },
		"every character of a version": func(p *buildinfo.Program) { p.Version = "aZ09.-_+" },
	} {
		p := good
		edit(&p)
		if err := p.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
