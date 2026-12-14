//go:build !windows

package main

func runAgent(cfg config) int { return runConsole(cfg) }

func command(name string, cfg config) int {
	cfg.log.Printf("unknown command %q (install and uninstall exist on Windows only)", name)
	return 2
}
