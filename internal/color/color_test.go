package color

import (
	"os"
	"strings"
	"sync"
	"testing"
)

func TestParseMode(t *testing.T) {
	valid := []struct {
		in   string
		want Mode
	}{
		{"auto", ModeAuto},
		{"always", ModeAlways},
		{"never", ModeNever},
		{"AUTO", ModeAuto},
		{" Always ", ModeAlways},
		{"\tNever\n", ModeNever},
	}
	for _, tc := range valid {
		got, err := ParseMode(tc.in)
		if err != nil {
			t.Errorf("ParseMode(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{"", "yes", "true", "on", "off", "1", "invalid"}
	for _, in := range invalid {
		_, err := ParseMode(in)
		if err == nil {
			t.Errorf("ParseMode(%q) succeeded, expected error", in)
			continue
		}
		for _, allowed := range []string{"auto", "always", "never"} {
			if !strings.Contains(err.Error(), allowed) {
				t.Errorf("ParseMode(%q) error %q should mention %q", in, err.Error(), allowed)
			}
		}
	}
}

func TestResolveEnabled_Precedence(t *testing.T) {
	cases := []struct {
		name  string
		mode  Mode
		env   map[string]string
		isTTY bool
		want  bool
	}{
		{
			name:  "auto on TTY with normal TERM enables color",
			mode:  ModeAuto,
			env:   map[string]string{"TERM": "xterm-256color"},
			isTTY: true,
			want:  true,
		},
		{
			name:  "auto on non-TTY disables color",
			mode:  ModeAuto,
			env:   map[string]string{"TERM": "xterm-256color"},
			isTTY: false,
			want:  false,
		},
		{
			name:  "auto on TTY with TERM=dumb disables color",
			mode:  ModeAuto,
			env:   map[string]string{"TERM": "dumb"},
			isTTY: true,
			want:  false,
		},
		{
			name:  "auto on TTY with non-empty NO_COLOR disables color",
			mode:  ModeAuto,
			env:   map[string]string{"NO_COLOR": "1", "TERM": "xterm-256color"},
			isTTY: true,
			want:  false,
		},
		{
			name:  "auto on TTY with empty NO_COLOR keeps color enabled",
			mode:  ModeAuto,
			env:   map[string]string{"NO_COLOR": "", "TERM": "xterm-256color"},
			isTTY: true,
			want:  true,
		},
		{
			name:  "auto on non-TTY with FORCE_COLOR enables color",
			mode:  ModeAuto,
			env:   map[string]string{"FORCE_COLOR": "1"},
			isTTY: false,
			want:  true,
		},
		{
			name:  "auto on non-TTY with CLICOLOR_FORCE enables color",
			mode:  ModeAuto,
			env:   map[string]string{"CLICOLOR_FORCE": "1"},
			isTTY: false,
			want:  true,
		},
		{
			name:  "auto on non-TTY with empty FORCE_COLOR stays disabled",
			mode:  ModeAuto,
			env:   map[string]string{"FORCE_COLOR": "", "CLICOLOR_FORCE": ""},
			isTTY: false,
			want:  false,
		},
		{
			name:  "non-empty NO_COLOR beats FORCE_COLOR and CLICOLOR_FORCE",
			mode:  ModeAuto,
			env:   map[string]string{"NO_COLOR": "1", "FORCE_COLOR": "1", "CLICOLOR_FORCE": "1"},
			isTTY: true,
			want:  false,
		},
		{
			name:  "FORCE_COLOR beats TERM=dumb in auto mode",
			mode:  ModeAuto,
			env:   map[string]string{"FORCE_COLOR": "1", "TERM": "dumb"},
			isTTY: false,
			want:  true,
		},
		{
			name:  "explicit always overrides NO_COLOR, TERM=dumb, and non-TTY",
			mode:  ModeAlways,
			env:   map[string]string{"NO_COLOR": "1", "TERM": "dumb"},
			isTTY: false,
			want:  true,
		},
		{
			name:  "explicit never overrides FORCE_COLOR, CLICOLOR_FORCE, and TTY",
			mode:  ModeNever,
			env:   map[string]string{"FORCE_COLOR": "1", "CLICOLOR_FORCE": "1", "TERM": "xterm-256color"},
			isTTY: true,
			want:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			if got := resolveEnabled(tc.mode, getenv, tc.isTTY); got != tc.want {
				t.Fatalf("resolveEnabled(%q, %v, isTTY=%v) = %v, want %v", tc.mode, tc.env, tc.isTTY, got, tc.want)
			}
		})
	}
}

func TestSetModeAndConfigure(t *testing.T) {
	t.Cleanup(func() { SetMode(ModeAuto) })

	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")

	if err := Configure("always"); err != nil {
		t.Fatalf("Configure(always) error: %v", err)
	}
	if !Enabled() {
		t.Fatal("Enabled() = false after Configure(always), want true")
	}
	if got := If(Red); got != Red {
		t.Fatalf("If(Red) = %q, want %q", got, Red)
	}

	if err := Configure("never"); err != nil {
		t.Fatalf("Configure(never) error: %v", err)
	}
	if Enabled() {
		t.Fatal("Enabled() = true after Configure(never), want false")
	}
	if got := If(Red); got != "" {
		t.Fatalf("If(Red) = %q, want empty string", got)
	}

	t.Setenv("FORCE_COLOR", "1")
	if err := Configure("auto"); err != nil {
		t.Fatalf("Configure(auto) error: %v", err)
	}
	if !Enabled() {
		t.Fatal("Enabled() = false with FORCE_COLOR=1 in auto mode, want true")
	}

	t.Setenv("NO_COLOR", "1")
	SetMode(ModeAuto)
	if Enabled() {
		t.Fatal("Enabled() = true with NO_COLOR=1 and FORCE_COLOR=1 in auto mode, want false")
	}

	if err := Configure("bogus"); err == nil {
		t.Fatal("Configure(bogus) succeeded, expected error")
	}
}

func TestIsTerminal_NonTerminalFiles(t *testing.T) {
	if IsTerminal(nil) {
		t.Fatal("IsTerminal(nil) = true, want false")
	}

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close()
	if IsTerminal(devNull) {
		t.Fatalf("IsTerminal(%s) = true, want false", os.DevNull)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	if IsTerminal(r) || IsTerminal(w) {
		t.Fatal("IsTerminal(pipe) = true, want false")
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	t.Cleanup(func() { SetMode(ModeAuto) })

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 200 {
				if id%2 == 0 {
					if j%2 == 0 {
						SetMode(ModeAlways)
					} else {
						SetMode(ModeNever)
					}
				} else {
					_ = Enabled()
					_ = If(Cyan)
				}
			}
		}(i)
	}
	wg.Wait()
}
