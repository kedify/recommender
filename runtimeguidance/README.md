# GPU and JVM advisory evidence

The input is one cluster's current workload UID, release, container and live Pod UIDs with their container start times. Both consumers evaluate the same 15-minute window using the supplied evaluation timestamp. Numbers in this policy are conservative canary gates. Validate candidates under representative load before changing a workload.

Prometheus series use the gauge `kedify_insights_runtime_sample` and labels `namespace`, `container`, `podUID`, `signal` and `source`. Device signals also carry `deviceUUID` and `profile`. Configure a trusted, cluster-local exporter or recording rule. Use the original application Pod UID from scrape discovery or device-to-Pod attribution. Ignore stale samples and exporter targets belonging to retired Pods. A shared node, a service address or a reused Pod name cannot identify the application container.

| Source | Signals | Mapping |
|---|---|---|
| kubernetes | allocation, jvm_expected | Whole GPU limit and exact extended resource name. An explicit JVM container marker can identify a missing runtime feed. |
| dcgm | utilization, framebuffer_used, framebuffer_total | DCGM Exporter 4.9 default GPU utilization ratio × 100 and framebuffer used/capacity bytes ÷ 1,048,576, each attributed to a device UUID and application Pod. Reject global or MIG device series for whole-device guidance. |
| device-inventory | exclusive | One per physical UUID only for a verified single assignment with MIG, MPS and time slicing disabled in the active device-plugin configuration. |
| serving | queue, throughput | Waiting requests and successful completed requests per second for this worker. |
| verified-canary | single_device_capacity | Successful sustained requests per second in a one-device trial at the deployment latency/error SLO. The provider verifies the same model, workload revision, request mix, batch policy, model precision, dedicated A100 profile and warm-up. Supply the labels `workloadUID` and `workloadRevision` explicitly. Omit the signal when any comparison is uncertain. |
| jvm-exporter | heap_used, heap_committed, heap_max, nonheap_used | Simpleclient Hotspot 0.16 area-level jvm_memory_bytes_used/committed/max gauges, grouping by heap or nonheap. Heap max is the observed effective ceiling. |
| jvm-exporter | direct_used, gc_fraction | jvm_buffer_pool_used_bytes for the direct pool. Sum per-collector rates of jvm_gc_collection_seconds_sum over one minute for the same JVM. A missing collector, reset across processes or sentinel value must remain unknown. |
| cgroup | container_used, container_limit | Container-scoped cgroup v2 memory.current and finite memory.max, in bytes. Check the limit against the current Kubernetes resource evaluation. |

Use one independently attributed stream per signal, Pod and device. Align inputs within the current container lifetime. Preserve missing points, reject conflicting sources and require at least 90% interval coverage with gaps no larger than 90 seconds for each required stream. The chart retains 15 one-minute maxima. The summary distinguishes measured, configured and derived fields and carries the source time and coverage for each. Resource-hours integrate observed allocation intervals only, with no price.

The GPU canary supports one worker, two dedicated whole A100-SXM4-80GB devices, one consistently unused device, positive sustained demand, a drained queue, and proven one-device capacity above peak throughput by 25%. A positive finding proposes a 2-to-1 trial on a separate canary with rollback if the serving SLO fails. The residency and memory-capacity gates apply even at zero utilization. Other profiles and partial sources retain observations for review.

The JVM policy never shrinks the heap from sampled headroom. It flags sustained heap and GC pressure or insufficient container headroom. For a finite verified limit, simultaneous sustained container pressure, heap pressure, GC time and insufficient room for measured native memory can justify a canary limit increase capped at 12.5%. Recheck node capacity and admission, and compare the canary's GC, memory and latency. Missing startup evidence or configuration holds numeric advice. Generic Kubernetes OOM analysis runs independently.
