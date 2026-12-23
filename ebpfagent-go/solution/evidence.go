package solution

// Levels describe what the source can establish, independently of severity.
type EvidenceLevel string

const (
	EvidenceSystem   EvidenceLevel = "L1"
	EvidenceBehavior EvidenceLevel = "L2"
	EvidenceToken    EvidenceLevel = "L3"
)

type EvidenceStatus string

const (
	EvidenceComplete     EvidenceStatus = "complete"
	EvidencePartial      EvidenceStatus = "partial"
	EvidenceInsufficient EvidenceStatus = "insufficient"
	EvidenceUnknown      EvidenceStatus = "unknown"
)

type EvidenceReason string

const (
	SequenceGap      EvidenceReason = "stream_sequence_gap"
	StreamChanged    EvidenceReason = "stream_changed"
	HistoryCapacity  EvidenceReason = "history_capacity_exceeded"
	SubjectCapacity  EvidenceReason = "subject_capacity_exceeded"
	TargetCapacity   EvidenceReason = "target_capacity_exceeded"
	AggregatedOrder  EvidenceReason = "aggregated_order_lost"
	MissingTime      EvidenceReason = "timestamp_missing"
	Unordered        EvidenceReason = "out_of_order"
	MissingField     EvidenceReason = "missing_field"
	Unsupported      EvidenceReason = "unsupported_event"
	DetectorTimeout  EvidenceReason = "detector_timeout"
	DetectorOpen     EvidenceReason = "detector_open"
	DetectorFailure  EvidenceReason = "detector_failure"
	UpstreamCanceled EvidenceReason = "upstream_canceled"
	BudgetExpired    EvidenceReason = "event_deadline"
	BucketBoundary   EvidenceReason = "bucket_boundary"
	Saturated        EvidenceReason = "counter_saturated"
)

type Measurement string

const (
	Exact       Measurement = "exact"
	Interval    Measurement = "interval"
	LowerBound  Measurement = "lower_bound"
	Unavailable Measurement = "unavailable"
)

func (r *DetectionResult) Degrade(status EvidenceStatus, reason EvidenceReason) {
	r.Incomplete = true
	r.Status = status
	r.Reasons = append(r.Reasons, reason)
}

// The current input carries no corroborating agent or token evidence. Normalize
// at the boundary too, including results from legacy solvers and extensions.
func (r *DetectionResult) NormalizeEvidence() {
	r.Level = EvidenceSystem
	if r.Status == "" {
		if r.Incomplete {
			r.Status = EvidenceInsufficient
		} else {
			r.Status = EvidenceComplete
		}
	}
	if r.Incomplete && r.Status == EvidenceComplete {
		r.Status = EvidencePartial
	}
	r.Incomplete = r.Status != EvidenceComplete
	if r.Measurement == "" {
		if r.Incomplete {
			r.Measurement = Unavailable
		} else {
			r.Measurement = Exact
		}
	}
}
