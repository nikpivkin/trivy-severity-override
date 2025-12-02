package main

import (
	"fmt"
	"maps"
	"slices"

	"github.com/aquasecurity/trivy/pkg/module/api"
	"github.com/aquasecurity/trivy/pkg/module/serialize"
	"github.com/aquasecurity/trivy/pkg/module/wasm"
	"github.com/aquasecurity/trivy/pkg/types"
)

var severityOverrides = map[string]string{
	"AVD-AWS-0090": "LOW",
}

const (
	version = 1
	name    = "severity-overrider"
)

// main is required for Go to compile the Wasm module
func main() {}

func init() {
	wasm.RegisterModule(SeverityOverrider{})
}

type SeverityOverrider struct{}

func (SeverityOverrider) Version() int {
	return version
}

func (SeverityOverrider) Name() string {
	return name
}

func (SeverityOverrider) PostScanSpec() serialize.PostScanSpec {
	return serialize.PostScanSpec{
		Action: api.ActionUpdate,
		IDs:    slices.Collect(maps.Keys(severityOverrides)),
	}
}

func (SeverityOverrider) PostScan(results types.Results) (types.Results, error) {
	for i, result := range results {
		for j, misconf := range result.Misconfigurations {
			if newSeverity, ok := severityOverrides[misconf.ID]; ok {
				results[i].Misconfigurations[j].Severity = newSeverity
				wasm.Info(fmt.Sprintf("change %s severity from %s to %s",
					misconf.ID, misconf.Severity, newSeverity))
			}
		}
	}
	return results, nil
}
