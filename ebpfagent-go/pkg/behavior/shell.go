package behavior

import (
	"regexp"
	"strconv"
	"strings"
)

// Match the envelope of a completed shell call, never error words in file contents.
var shellResult = regexp.MustCompile(`^(?:Chunk ID: [a-zA-Z0-9_-]+\n)?(?:Wall time: [0-9.]+ seconds\n)?(?:Process exited with code |Exit code: )(-?[0-9]+)\n(?:Wall time: [0-9.]+ seconds\n)?(?:Original token count: [0-9]+\n)?Output:\n`)

func ShellResult(output string) (string, int, bool) {
	output = strings.ReplaceAll(output, "\r\n", "\n")
	m := shellResult.FindStringSubmatch(output)
	if m == nil {
		return output, 0, false
	}
	code, err := strconv.Atoi(m[1])
	return output[len(m[0]):], code, err == nil
}
