package batch

import "testing"

func TestNativeKeepsPrunedPodFactsAndDeduplicatesUpdates(t *testing.T) {
	labels := map[string]string{"namespace": "ns", "workloadKind": "ScaledJob", "workloadName": "worker", "workloadUID": "parent", "container": "app", "release": "r1", "input": "small"}
	var source Native
	add := func(at int64, k string, value float64) { labels["observation"] = k; source.Add(labels, at, value) }
	add(9000, "current_request_bytes", 80)
	add(9000, "complete_since_ms", 100)
	labels["jobUID"] = "job-1"
	labels["jobName"] = "one"
	add(8200, "created_ms", 2000)
	add(8200, "outcome", 3)
	add(8200, "end_ms", 8000)
	add(8200, "failed_pods", 1)
	labels["podUID"] = "pod-A"
	add(4000, "pod_created_ms", 2200)
	add(4000, "oom", 1)
	add(4000, "restarts", 1)
	add(3100, "observed_memory_bytes", 97)
	add(3100, "observed_memory_bytes", 97)
	delete(labels, "podUID")
	add(6000, "outcome", 1)
	got := source.Reviews(1, 9300)
	if len(got) != 1 || got[0].Failed != 1 || got[0].MissingUsage != 0 || got[0].ProposedRequest != 0 || len(got[0].Runs) != 1 {
		t.Fatalf("%+v", got)
	}
	p := got[0].Runs[0].Pods[0]
	if p.UID != "pod-A" || !p.OOM || p.Restarts != 1 || p.ObservedMemory != 97 {
		t.Fatalf("pruned Pod: %+v", p)
	}
}
