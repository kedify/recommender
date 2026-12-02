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

func TestConflictingJobIdentityUsesLatestSnapshotOnce(t *testing.T) {
	for i := range 40 {
		var n Native
		labels := map[string]string{"namespace": "ns", "workloadKind": "ScaledJob", "workloadName": "worker", "workloadUID": "parent", "container": "app", "release": "current", "input": "small"}
		add := func(at int64, k string, v float64) { labels["observation"] = k; n.Add(labels, at, v) }
		add(9000, "current_request_bytes", 80)
		add(9000, "complete_since_ms", 100)
		labels["jobUID"] = "job"
		labels["jobName"] = "one"
		for j := range 2 {
			older := (i+j)%2 == 0
			at := int64(8000)
			labels["release"] = "current"
			if older {
				at = 6000
				labels["release"] = "old"
			}
			add(at, "created_ms", 2000)
			add(at, "outcome", 3)
			add(at, "end_ms", 5500)
		}
		got := n.Reviews(1, 9300)[0]
		if len(got.Runs) != 1 || got.Failed != 1 || got.OtherRevisions != 0 || got.Runs[0].ObservedAt != 8000 || got.ProposedRequest != 0 {
			t.Fatalf("conflicting execution: %+v", got)
		}
	}
}

func TestNativeIncompleteAndAsOfCutoff(t *testing.T) {
	var n Native
	labels := map[string]string{"namespace": "ns", "workloadKind": "CronJob", "workloadName": "pages", "workloadUID": "parent", "container": "worker", "release": "current", "input": "small"}
	add := func(at int64, k string, value float64) { labels["observation"] = k; n.Add(labels, at, value) }
	add(9000, "current_request_bytes", 80)
	add(9000, "complete_since_ms", 100)
	if got := n.Reviews(1, 9300); len(got) != 1 || got[0].ProposedRequest != 0 || len(got[0].Runs) != 0 {
		t.Fatalf("owner alone: %+v", got)
	}
	labels["jobUID"] = "job"
	labels["jobName"] = "one"
	labels["podUID"] = "pod"
	add(8200, "pod_created_ms", 3000)
	if got := n.Reviews(1, 9300)[0]; got.Incomplete != 1 || len(got.Runs[0].Pods) != 1 {
		t.Fatalf("Pod without Job status: %+v", got)
	}
	delete(labels, "podUID")
	add(8200, "created_ms", 2000)
	add(8200, "outcome", 1)
	labels["podUID"] = "pod"
	add(10000, "observed_memory_bytes", 180)
	if got := n.Reviews(1, 9300)[0]; got.MissingUsage != 1 || len(got.Runs[0].Pods) != 0 || got.ProposedRequest != 0 {
		t.Fatalf("future Pod: %+v", got)
	}
	delete(labels, "podUID")
	add(10000, "created_ms", 2000)
	add(10000, "outcome", 1)
	add(10000, "end_ms", 9600)
	if got := n.Reviews(1, 9300)[0]; got.Incomplete != 1 || got.Successful != 0 || len(got.Runs) != 1 {
		t.Fatalf("later delivery hid incomplete execution: %+v", got)
	}
}
