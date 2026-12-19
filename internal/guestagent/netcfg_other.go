//go:build !linux && !windows

package guestagent

import "errors"

type osConfigurator struct{}

func (osConfigurator) SetHostname(string) (bool, error) {
	return false, errors.New("not supported on this system (Linux and Windows guests only)")
}

func (osConfigurator) SetNetwork([]iface) error {
	return errors.New("not supported on this system (Linux and Windows guests only)")
}
