//go:build unix

package safepath

import "syscall"

const syscallNoFollow = syscall.O_NOFOLLOW

func syscallStatInfo(value any) (int, uint64, bool) {
	stat, ok := value.(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), uint64(stat.Nlink), true
}
