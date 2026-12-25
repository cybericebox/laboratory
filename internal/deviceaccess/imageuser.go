package deviceaccess

import "github.com/cybericebox/laboratory/internal/names"

// launchedUser is the service user of a container that the operator started through the launcher (`probe launch ... -user U -- argv`):
// the launcher runs as root and drops to it, so the process block of the container says root although the device runs as U, the user of
// its image (or the one the platform named for it). Empty for every other container: its process block has the image's user already.
func launchedUser(args []string) string {
	if len(args) < 2 || args[0] != names.ProbeBinary || args[1] != "launch" {
		return ""
	}
	for i := 2; i+1 < len(args) && args[i] != "--"; i++ {
		if args[i] == "-user" {
			return args[i+1]
		}
	}
	return ""
}
