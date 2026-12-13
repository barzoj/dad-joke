package enroll

import (
	"os"
	"runtime"
	"time"
)

func osHostname() (string, error) {
	return os.Hostname()
}

func osVersion() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func nowUTC() time.Time {
	return time.Now()
}
