//go:build !linux

package discovery

import (
	"context"
	"errors"
	"time"
)

func CheckSupport() error                                       { return errors.New("ICMP discovery is currently supported only on Linux") }
func Ping(context.Context, string, time.Duration) (bool, error) { return false, CheckSupport() }
