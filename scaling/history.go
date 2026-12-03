package scaling

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
)

// Append keeps only the contiguous history for the effective config, owner,
// generated controller and workload release. A deletion/recreation starts anew.
func (in *Input) Append(s Snapshot) {
	if !reflect.DeepEqual(in.Config, s.Config) {
		in.Config = s.Config
		in.Samples = nil
	}
	if len(in.Samples) == MaxSamples {
		in.Samples = in.Samples[1:]
	}
	in.Samples = append(in.Samples, s.Sample)
}

func Decode(r io.Reader, dest any) error {
	const maxBytes = 2 << 20
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxBytes {
		return errors.New("scaling resource response exceeds byte budget")
	}
	return json.Unmarshal(b, dest)
}

// UtilizationImpact returns equivalent average CPU in millicores per replica.
// For a Resource target callers supply every effective container request; a
// ContainerResource target involves only its named container.
type CPUImpact struct {
	Before float64 `json:"beforeMilliCPU"`
	After  float64 `json:"afterMilliCPU"`
}

func UtilizationImpact(metricType, targetType, container, changed string, pct int, requests map[string]float64, proposed float64) (CPUImpact, bool) {
	if targetType != "Utilization" || pct <= 0 || changed == "" || (!(proposed > 0) || math.IsInf(proposed, 0)) || (!(requests[changed] > 0) || math.IsInf(requests[changed], 0)) {
		return CPUImpact{}, false
	}
	base := requests[changed]
	switch metricType {
	case "Resource":
		base = 0
		for _, cpu := range requests {
			if !(cpu > 0) || math.IsInf(cpu, 0) {
				return CPUImpact{}, false
			}
			base += cpu
		}
	case "ContainerResource":
		if container != changed {
			return CPUImpact{}, false
		}
	default:
		return CPUImpact{}, false
	}
	factor := float64(pct) / 100
	return CPUImpact{base * factor, (base - requests[changed] + proposed) * factor}, true
}
