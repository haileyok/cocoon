//go:build !linux

package db

func syncHoldsUpWriters(string) bool { return false }
