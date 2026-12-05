package fingerprint

import (
	"errors"
	"fmt"
	"time"
)

var errNilState = errors.New("fingerprint: session state must not be nil")

// Evaluate compares the observed factors with the baseline held in state and
// mutates state to record the decision. A nil or uninitialised state is
// onboarded rather than treated as drift. The returned Decision explains the
// verdict and carries the recorded drift events.
func (e *Engine) Evaluate(state *State, factors []Factor) (*Decision, error) {
	if state == nil {
		return nil, errNilState
	}

	for _, factor := range factors {
		if factor.Weight <= 0 {
			return nil, fmt.Errorf("factor %q has non-positive weight %d", factor.Name, factor.Weight)
		}
	}

	now := e.now()
	state.LastSeen = now

	if len(state.Baselines) == 0 {
		return e.onboard(state, factors), nil
	}

	matchedWeight, totalWeight := 0, 0
	decision := &Decision{Action: ActionAllow}

	for _, factor := range factors {
		totalWeight += factor.Weight

		baseline, known := state.Baselines[factor.Name]
		kind := classify(baseline, known, factor)

		switch kind {
		case ChangeNone:
			matchedWeight += factor.Weight
		case ChangeStrong:
			decision.StrongChanged = true
			decision.Events = append(decision.Events, DriftEvent{
				At:       now,
				Factor:   factor.Name,
				Kind:     ChangeStrong,
				OldValue: baseline,
				NewValue: factor.Value,
			})
		case ChangeWeak:
			decision.Events = append(decision.Events, DriftEvent{
				At:       now,
				Factor:   factor.Name,
				Kind:     ChangeWeak,
				OldValue: baseline,
				NewValue: factor.Value,
			})
		case ChangeMissing:
			decision.MissingFactors = append(decision.MissingFactors, factor.Name)
			decision.Events = append(decision.Events, DriftEvent{
				At:       now,
				Factor:   factor.Name,
				Kind:     ChangeMissing,
				OldValue: baseline,
			})
		}
	}

	score := 0
	if totalWeight > 0 {
		score = matchedWeight * 100 / totalWeight
	}
	decision.Score = score
	state.StabilityScore = score

	if len(decision.Events) > 0 {
		state.DriftTimestamps = append(state.DriftTimestamps, now)
	}

	windowCount := e.countWindowDrift(state, now)
	decision.WindowDriftCount = windowCount

	switch {
	case decision.StrongChanged:
		decision.Action = ActionInvalidate
	case score < e.cfg.MinStabilityScore:
		decision.Action = ActionInvalidate
	case e.cfg.MaxDriftPerWindow > 0 && windowCount > e.cfg.MaxDriftPerWindow:
		decision.Action = ActionInvalidate
	case len(decision.Events) > 0:
		decision.Action = ActionTolerate
	}

	for i := range decision.Events {
		decision.Events[i].StabilityScore = score
		decision.Events[i].Invalidate = decision.Action == ActionInvalidate
	}

	e.record(state, decision)

	if decision.Action == ActionTolerate {
		e.adoptBaselines(state, decision, factors)
	}

	return decision, nil
}

// onboard establishes the first observed factors as the trusted baseline.
// Missing factors are recorded with an empty baseline; no drift is raised.
func (e *Engine) onboard(state *State, factors []Factor) *Decision {
	for _, factor := range factors {
		state.Baselines[factor.Name] = factor.Value
		state.FactorStability[factor.Name] = factor.Stability
		state.FactorWeights[factor.Name] = factor.Weight
	}
	state.StabilityScore = 100

	missing := make([]string, 0)
	for _, factor := range factors {
		if factor.Value == "" {
			missing = append(missing, factor.Name)
		}
	}

	return &Decision{
		Action:         ActionOnboard,
		Score:          100,
		MissingFactors: missing,
	}
}

// classify determines how an observed factor relates to its baseline.
func classify(baseline string, known bool, factor Factor) ChangeKind {
	if factor.Value == "" {
		// A missing factor whose baseline is already empty was tolerated on a
		// previous request, so it is a match rather than a fresh drift event.
		if known && baseline == "" {
			return ChangeNone
		}
		return ChangeMissing
	}
	if !known {
		// A newly appearing factor that had no baseline is treated as drift
		// at its declared stability level.
		if factor.Stability == Strong {
			return ChangeStrong
		}
		return ChangeWeak
	}
	if baseline == factor.Value {
		return ChangeNone
	}
	if factor.Stability == Strong {
		return ChangeStrong
	}
	return ChangeWeak
}

// countWindowDrift prunes drift timestamps older than the window and returns
// the number of drift events still inside it.
func (e *Engine) countWindowDrift(state *State, now time.Time) int {
	cutoff := now.Add(-e.cfg.DriftWindow)
	kept := state.DriftTimestamps[:0]
	for _, ts := range state.DriftTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	state.DriftTimestamps = kept
	return len(kept)
}

// record persists the drift events onto the session state and keeps the
// bounded history and "last drift" fields in sync.
func (e *Engine) record(state *State, decision *Decision) {
	if len(decision.Events) == 0 {
		return
	}

	state.DriftHistory = append(state.DriftHistory, decision.Events...)
	if e.cfg.MaxHistory > 0 && len(state.DriftHistory) > e.cfg.MaxHistory {
		state.DriftHistory = state.DriftHistory[len(state.DriftHistory)-e.cfg.MaxHistory:]
	}

	last := decision.Events[len(decision.Events)-1]
	event := last
	state.LastDrift = &event
}

// adoptBaselines moves the tolerated factor values into the baseline so the
// next identical request is a match rather than another drift event. Only
// factors that actually drifted on this tolerated decision are adopted;
// factors that already matched must keep their existing baseline.
func (e *Engine) adoptBaselines(state *State, decision *Decision, factors []Factor) {
	drifted := make(map[string]struct{}, len(decision.Events))
	for _, event := range decision.Events {
		drifted[event.Factor] = struct{}{}
	}

	for _, factor := range factors {
		if _, ok := drifted[factor.Name]; !ok {
			continue
		}
		state.Baselines[factor.Name] = factor.Value
		state.FactorStability[factor.Name] = factor.Stability
		state.FactorWeights[factor.Name] = factor.Weight
	}
}
