//go:build !unix

package main

import "errors"

// execProcess is unix only: elsewhere use `warden secret env --out FILE`.
func execProcess(string, []string, []string) error {
	return errors.New("warden secret exec needs a unix system; use warden secret env --out FILE")
}
