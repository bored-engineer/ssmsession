package ssmsession

import (
	"slices"
	"strconv"
	"strings"
)

// Features are supported by agents newer than these versions.
var (
	versionDisconnectFlag = []int{2, 3, 707, 0}
	versionTerminateFlag  = []int{2, 3, 722, 0}
	versionMux            = []int{3, 0, 196, 0}
	versionMuxNoKeepAlive = []int{3, 1, 1511, 0}
)

// agentNewerThan reports whether the agent is newer than v. It is false for
// versions that can't be parsed.
func (s *session) agentNewerThan(v []int) bool {
	return newerThan(s.ch.Handshake().AgentVersion, v)
}

func newerThan(version string, v []int) bool {
	parts := strings.Split(version, ".")
	if len(parts) != len(v) {
		return false
	}
	parsed := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return false
		}
		parsed[i] = n
	}
	return slices.Compare(parsed, v) > 0
}
