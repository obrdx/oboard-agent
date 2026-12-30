//go:build !linux

package agent

import (
	"context"
	"errors"
	"github.com/OboardProject/oboard-agent/internal/model"
)

func discoverQGA(context.Context, model.QGARequest) model.QGAStatus { return model.QGAStatus{} }
func applyQGAProtection(model.QGAPolicy, model.QGAPolicy, func() error) error {
	return errors.New("qga_unsupported")
}
