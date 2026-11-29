package heartbeat

// PolicySink receives desired_policy_version from a successful heartbeat.
// Implementations must not block (same contract as jobs.PendingSink.Enqueue).
type PolicySink interface {
	NotifyDesired(version int32)
}
