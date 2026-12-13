//go:build !unix

package client

import (
	"context"
	"errors"
)

func lockFile(context.Context, string) (func(), error) {
	return nil, errors.New("parent credential files need a unix host (advisory locks)")
}
