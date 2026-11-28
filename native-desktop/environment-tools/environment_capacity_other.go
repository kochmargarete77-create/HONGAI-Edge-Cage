//go:build !windows && !darwin

package main

import "errors"

func environmentCapacityControlPrivacy(string, bool) error {
	return errors.New("WINDOWS_OR_MACOS_REQUIRED")
}
