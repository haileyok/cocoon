//go:build !linux

package db

// writersGoOn is only known for Linux.
func writersGoOn(string) bool { return false }
