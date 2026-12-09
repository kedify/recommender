# Kedify Recommender

This Go module contains the resource recommendation calculations shared by Kedify
services and the Kedify CLI. It does not query metrics, call Kubernetes, serve
HTTP, or store recommendations.

The `analysis` package accepts normalized per-container observations and a policy.
It returns deterministic CPU and memory request/limit recommendations together
with the evidence and data quality used to produce them.

```go
import "github.com/kedify/recommender/analysis"

output, err := analysis.Analyze(snapshot, policy)
```

Callers fetch raw range vectors and map them into `analysis.Input`; calculations
and CPU counter normalization happen in this package. Input schema v2 rejects v1
input; results use output schema v3 and resource detector version 11. Consumers
should update generated output bindings and invalidate cached findings when upgrading.
All timestamps are original Unix milliseconds, including current settings and
identity. Do not stamp carried-forward values with query evaluation times. CPU
gauges use millicores, memory uses bytes, and `cpu-counter-seconds` uses cumulative
CPU seconds. Adjacent counter observations become millicores using delta / elapsed
seconds × 1000; resets use the post-reset counter value. These are interval-average
rates, including across collection outages; no intermediate observations are
invented, and missing measurements reduce coverage.

Group observations by namespace, workload kind/name and container. The target and
current identity select one workload UID and release. Keep other releases in raw
series so the engine can detect visible rollback boundaries. Each replica/counter
lifetime has a distinct series ID; preserve pod UID when available. Never sum
replica usage into a per-container setting. The engine computes nearest-rank CPU
percentiles per series, then takes the maximum across replicas; memory uses the
maximum of every selected raw observation. Repeated source timestamps count once;
conflicting values at the same timestamp are rejected.

Current identity and settings must be fresh and unambiguous. Supply
`ReleaseStartedAt` from an activation event when available, or leave it zero.
The engine then starts at the first matching observation after the latest observed
other release for that UID. This excludes visible A→B→A history. Output explicitly
marks `releaseStartInferred`: an unobserved intermediate release cannot be detected
from metrics alone. An authoritative activation boundary is needed to resolve that
source limitation. Deleted/recreated workload UIDs are never pooled.

Each resource independently reports observed start/end, distinct sample count,
series count, inferred median cadence and coverage. Coverage
is the union of observed timestamps for the current release across pod lifetimes,
divided by the selected release segment duration rather than pre-release lookback,
with intervals capped at 1.25 times the median source cadence to tolerate bounded
timestamp jitter, and one cadence of edge tolerance. The same interval cap applies
to the supporting series' confidence. Longer collection gaps still reduce coverage;
no samples are interpolated. Healthy scale-out or pod replacement retains
established release history.
`sampleCount` reports all distinct per-series samples; `observationCount` reports
distinct timestamps across series after normalization (including CPU counter
conversion) and is the count checked against `minimumSamples`. Confidence uses unique release
timestamps, measured release history and coverage and is capped at 95. It is also
capped by the history, sample count and coverage of the series supplying the sizing
value; a newly busy replica can justify growth without borrowing another replica's
confidence. Equal sizing values use the strongest independently supporting series.
Only fresh observed pods count against current inventory. Stale samples,
insufficient history, too few samples and insufficient overall coverage block
sizing; an isolated collection outage does not independently veto a recommendation.
The defaults require one hour of observed history, 30 distinct observation times,
90% coverage, and observations no older than five minutes. One hour of minute-level
scrapes can qualify, including modest gaps within the coverage guard. Shortening a
query does not shorten the history guard. A caller can explicitly choose other
minimums through the effective policy; automatic seasonal detection is outside
this package.

Callers may supply `previousReleases`, ordered newest to oldest, on a container
observation. CPU and memory independently fall back when the current rollout has
missing usage, insufficient history, or insufficient samples. At most the first
three previous rollouts are examined. The first candidate passing all usage
quality checks wins; samples from different rollouts are never pooled. An
eligible current rollout always wins, including when it needs no material change.

Each previous rollout supplies its release ID, raw CPU/memory series, and the last
historical evaluation time; an optional activation boundary can be provided.
Historical evidence is evaluated at that time, capped at the current rollout's
start, and retains its original timestamps. `rolloutFallback` in each resource
result identifies the historical source and preserves the current rollout's
failed data-quality checks. The result target, identity, allocation signals,
inventory checks, OOM events, and leak detection remain current. Historical pod
counts cannot authorize downsizing currently unobserved pods. Existing callers
that omit `previousReleases` keep current-rollout-only behavior.

Inventory counts must describe the selected UID/release/container: eligible,
observed eligible, and excluded containers. Mark inventory unavailable when the
source cannot supply that denominator. Unknown, stale, incomplete or excluded
inventory blocks downsizing, including introducing a limit where zero means no
limit. Well-covered usage can still justify growth with partial quality. Inconsistent
current settings across replicas must be marked unavailable by the adapter.

For a current request or limit that is known to be absent, supply
`Signal{Available: true, Unset: true, Timestamp: observedAt}`. This is distinct
from an observed numeric zero and from `Available: false` (unknown). Reviewed
patches treat an explicit zero limit as a configured ceiling and withhold a
request change when its baseline might be inherited from a configured limit.
The value
must remain zero when `Unset` is true; it is a placeholder, not an allocation.
Since detector version 7, initializing an unset setting bypasses absolute and
relative minimum-change thresholds. Evidence, freshness, bounds, inventory,
OOM and requests-only guards still apply. In particular, introducing an unset
limit still requires safe inventory and OOM evidence. Numeric signals that omit
`unset` retain their previous behavior, including explicit zero values.
Recommendations mark such initialization with `currentUnset: true`; their
`currentValue` is then only a placeholder. Decision traces record
`initialize unset setting` instead of a change from zero.

Effective policy contains CPU percentile/max, headroom, request/limit ratios,
request-only behavior, resource bounds, material-change thresholds and evidence
guards. Defaults use CPU bounds 20–64,000 millicores and memory bounds 10 MiB–1 TiB;
material change requires both 10% and 50 millicores / 8 MiB. Limits cannot fall below
the retained request. Every resource returns measured evidence and explicit quality
reasons; an empty recommendation list always includes a no-action reason. Detector
and normalized-policy identities are independent from schema versions. Consumers
should pin a released module version and invalidate/recompute old findings.

A requests-only CPU strategy can enable `cpu.existingLimitsOnly` to evaluate
verified finite caps alongside the same primary requests. An observed absent or
zero allocation stays uncapped. All material cap changes require fresh usage,
identified current runtimes, applied-quota boundaries and aligned CFS coverage
for every eligible Pod. Each Pod needs a usage observation within the verified
CFS intervals at its current quota. A counter-derived rate needs both readings at that
quota. Cuts retain the recurring-demand and throttling vetoes.
A numeric raise requires repeated pressure in verified current intervals and
recurring measured demand on a pressured Pod materially above its current cap.
The request-ratio candidate must not materially exceed that measured demand
times headroom. When measured demand exceeds the proposed cap, the estimate
offers partial relief. The trace records the candidate and measured demand.
For a Pod that stays at one restrictive quota, its measured consumption usually
cannot establish the size of a raise. Earlier observations from the same runtime
under a looser quota can provide that evidence.
This mode emits `resource-analysis-output/v4`; legacy requests-only and full
limit strategies continue to emit v3. Older policy readers execute requests-only
sizing and older patch builders reject saved v4 analysis.

When an adapter supplies `inventory.currentPods`, the keys identify current Pods
and the values give the running container start time in Unix milliseconds. A zero
start preserves Pod identity while leaving the runtime unknown. Historical usage
can inform the aggregate. Only fresh members of this snapshot establish current
coverage. Strict CPU-limit proof requires aligned counters at the current applied
quota and runtime. The adapter sets `cpuGuardStart` on full CFS series to bound proof to
the verified quota segment while retaining historical classification evidence. New CPU limits require recurring demand to fit without requiring CFS
counters from an uncapped container.

With memory safety enabled, a shorter current rollout's observed peak floors a
historical estimate. An incomplete OOM collection holds memory reductions and
new limits. A verified current Pod's earlier OOM can predate a collector's first
observation. A recorded activation or intervening rollout still excludes old
events. After an inventory gap, `identity.usageStart` bounds usage, quota proof,
historical fallback, and growth. A verified current Pod can attest an earlier
OOM without reviving pre-gap usage. A retired Pod’s same-rollout OOM before
an uncertain gap holds reductions without supplying a numeric floor.

Saved patch reviews mark the four connected read-only checks as unperformed:
Deployment target, revision, current resources, and freshness. Write permission,
admission, and server-side dry run belong to the apply workflow.

## OOM observations

Callers may supply `ContainerObservation.OOMKills` as normalized positive OOM
termination events. The engine has no metric names, PromQL, Kubernetes clients,
or source-specific adapters. Each event has a stable `ID`, the original termination
`Timestamp` in Unix milliseconds, `WorkloadUID`, `Release`, optional `PodUID`, and
optional `MemoryLimitBytes` for the finite limit in effect at termination:

```go
container.OOMKills = []analysis.OOMKill{{
    ID:               "pod-uid/app/1800000060000",
    PodUID:           "pod-uid",
    WorkloadUID:      container.Target.WorkloadUID,
    Release:          container.Target.Release,
    Timestamp:        1800000060000,
    MemoryLimitBytes: 512 * 1024 * 1024,
}}
policy := analysis.DefaultPolicy()
policy.Memory.OOMKilledCoefficient = 1.5 // Default: 50% increase after an OOM kill.
```

The adapter must establish the workload/release identity at the event time before
assigning it to this container. Use zero or omit `MemoryLimitBytes` when the
event-time limit is unknown or unlimited; do not substitute today's limit.
Repeated scrapes of one termination retain the same event ID and timestamp.
Repeated observations of the same event merge a known and unknown limit.
Conflicting identities, timestamps, or known limits are rejected. All supplied observations are validated before filtering by time or
workload/release identity. Events are sorted deterministically and input is not mutated.

Only events within the requested window and selected workload UID/release segment
affect memory. Events from before a rollback boundary or from another workload UID
are excluded, as are future events. Event age is not current-signal freshness:
a kill earlier in the selected history still matters even if its pod has gone.
Events do not establish usage coverage. A verified current-release event can
establish an inferred activation boundary when usage samples are absent; known
activation boundaries and observed rollback boundaries still restrict events.

For events with a known limit, the calculation follows KRR's memory rule:

```text
baseline = peak observed memory × memory.headroomCoefficient
OOM floor = maximum event-time memory limit × memory.oomKilledCoefficient
request candidate = max(baseline, OOM floor)
```

For example, a 512 MiB limit exceeded by an OOM produces a 768 MiB floor with the
default coefficient. The normal memory limit/request ratio then applies; set
`memory.limitsToRequestsRatio` to 1 for equal requests and limits, as in KRR.

A timestamp-only event uses the current finite memory limit as its sizing base,
then the current memory request if no finite limit is known, then qualifying
usage as a final fallback. This is recorded as a fallback, never as the historical
failed limit. The coefficient applies once; repeated events do not compound it.
Unknown failed limits still block reductions and introduction of a finite limit,
and produce `unknown-oom-memory-limit`. The largest event contribution wins.
The coefficient must be finite and at least 1; zero selects the default 1.5.

A current-release OOM with a positive sizing base authorizes memory increases
without usage samples, minimum history, coverage, or fresh usage. Missing usage
remains visible as partial data quality, and usage confidence is zero for this
path. No reduction is authorized by insufficient usage. Identity, current-setting
freshness, material-change, bounds, and request/limit consistency guards still
apply. CPU sizing remains usage-based. Omitting the optional events preserves
usage-based sizing; it does not assert that no kills occurred.

Memory output includes:

- `notices: ["oom-kill-detected"]` and `evidence.oomKills`, even if a guard blocks
  recommendations. Detection by itself does not degrade data quality.
- `oomAdjustment` when sizing is eligible: `baselineRequestBytes`,
  `oomRequestFloorBytes`, `usedCurrentFallback`, and `usedUsageFallback` explain the calculation before
  bounds and action filtering. The floor may already be below the baseline, or
  bounds/material-change guards may prevent a resulting recommendation.
- `effectivePolicy.memory.oomKilledCoefficient` records the effective multiplier.

The OOM coefficient is included in the normalized policy hash. Consumers using
this feature must pin a module version containing it and invalidate cached
findings from older detectors/policies.

### Adapter guidance

- **Kedify agent:** `container_last_oom_kill_timestamp` stores the termination
  time in its **value**, in Unix seconds. Convert that value to milliseconds;
  the metric sample timestamp is the collection time. Use the `podUID`,
  `workloadUID`, `workloadRevision`, and container labels to establish identity.
  Construct a stable event ID from pod UID, container, and termination time.
  The timestamp metric itself supplies no memory limit. Attach a limit only if
  historical evidence establishes it at termination. Respect
  `container_oom_collection_status`; absence of series under denied, unavailable,
  or over-budget collection is not proof of zero kills.
- **kube-state-metrics:** join a positive
  `kube_pod_container_status_last_terminated_reason{reason="OOMKilled"}` with
  `kube_pod_container_status_last_terminated_timestamp` for the same pod UID and
  container, then convert its timestamp value to milliseconds. Resolve historical
  owner/release identity and, if available, the memory resource limit at the event
  time. A reason gauge alone does not establish the event time; do not stamp it
  with each scrape time. See the [KSM pod metrics reference](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/workload/pod-metrics.md).
- **Other sources:** Kubernetes termination status, event stores, or offline JSON
  may populate the same structure directly. Do not infer an OOM solely from a
  restart count or exit code. Source collection and conversion belong to callers.

## Optional potential memory-leak detection

Enable the advisory detector when calling the same `Analyze` entry point:

```go
policy := analysis.DefaultPolicy()
policy.Memory.LeakDetection = &analysis.MemoryLeakPolicy{} // Enable defaults.
output, err := analysis.Analyze(snapshot, policy)
```

`nil` (the default) disables detection and omits its policy/output fields. In JSON,
use `"memory": {"leakDetection": {}}` within the policy to enable defaults; omit
`leakDetection` or use `null` to disable it. Nonzero policy fields override defaults.
The detector consumes the existing byte-valued memory gauges and normalized OOM
events; it has no metric names, runtime dependencies, or source-specific adapters.
Keep the memory measurement semantics consistent within a series.

The algorithm looks for a persistently rising **lower baseline**, rather than
ever-higher peaks that may be reclaimed by GC:

1. Select the current workload UID/release segment and the latest 24 hours. Analyze
   each replica/container lifetime separately; do not stitch releases or replicas
   together. Skip the first 30 minutes of each observed lifetime as warmup. A known
   OOM termination also splits an episode when the adapter has reused a series ID.
   Adapters must still give all container lifetimes distinct IDs: non-OOM restarts
   cannot reliably be inferred from a drop in memory usage.
2. Divide each episode into complete 30-minute buckets. Sort the memory values in
   each bucket and take P10: the value at the one-based rank `ceil(0.10 * count)`.
   This estimates the lower baseline and reduces the effect of short-lived peaks;
   it is not a measurement of live heap or a detected GC event.
3. Require at least two hours after warmup and at least four usable complete buckets,
   each with five distinct source samples. Skip empty or undersampled buckets;
   they need not be adjacent and are never replaced with zero-valued baselines.
   Apply `evidence.minimumCoverage` to the **whole episode** (default 90%),
   including empty buckets in its denominator. The usable buckets must also
   supply the configured minimum history. Apply `freshnessSeconds` (default five
   minutes) to the episode's final sample. One replica cannot supply another's
   missing coverage. A matching pod's OOM may explain why an episode ended before
   evaluation time if its final sample was fresh at termination. An OOM with
   unknown pod identity cannot establish that link.
4. Fit a robust [Theil–Sen trend](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.theilslopes.html):
   the median slope between every pair of usable bucket baselines, using their
   actual elapsed time so missing buckets do not compress time, implemented locally
   without dependencies. Require a positive slope and at least 80% of earlier/later
   bucket pairs to increase. The median baseline of the last quarter of buckets
   must exceed that of the first quarter by both 16 MiB and 5%. When the starting
   baseline is zero, only the absolute growth threshold applies.
5. Require the trend to continue in the latest quarter (at least six buckets,
   or the latest three to five buckets for early findings):
   the same 80% consistency threshold and a slope at least 25% of the whole-episode
   slope. This suppresses startup steps, caches that have plateaued, and sustained
   recovery. Correlated OOMs support the finding but never establish a leak alone.

Tune the exposed lookback, bucket duration, warmup, minimum history/samples,
absolute/relative growth, and trend consistency through `MemoryLeakPolicy`.
Durations use seconds; zero fields select defaults. Policies must retain at least
four buckets of minimum history and at most 256 buckets in the lookback, bounding the
pairwise computation independently of the number of raw samples. P10 and the recent
trend check are fixed parts of the detector. Version `5` also splits episodes at
verified runtime starts and retains pre-restart episodes for classification.

Each memory result gains `memoryLeak`, including:

- `status`: `potential-leak` if any episode passes the heuristic;
  `no-leak-pattern` if all considered episodes were evaluable and none passes;
  `insufficient-data` when none passes and evidence is incomplete or unavailable.
- The detector version, selected window, evaluated/suspected/skipped episode counts,
  and explicit reasons. A positive finding may coexist with skipped episodes.
  Selected series with no samples in the lookback count as skipped episodes, with
  missing or stale usage reasons; they cannot support a `no-leak-pattern` result.
- Per-episode series/pod identity, observed interval, sample/bucket counts, coverage,
  starting/ending baselines, growth in bytes and as a fraction, overall/recent slopes
  in bytes/hour, and trend consistency. Consistency is a measured fraction of
  increasing pairs, **not a probability of a leak**. `relativeGrowth` is omitted
  when the starting baseline is zero.
- `usableHistoryHours`: complete buckets with enough source samples, excluding
  warmup and unusable buckets. This is the history used for the confidence score.
- `confidence`: a positive finding's heuristic evidence-strength score (0–95),
  separate from sizing confidence and **not a calibrated probability of a leak**.
  Shorter history and smaller absolute/relative growth receive lower scores.
  History strength saturates at six usable hours (or a longer configured minimum);
  growth strength saturates when both growth measures reach four times their
  configured thresholds. The score is `round(95 * sqrt(historyStrength *
  growthStrength) * coverage * min(overallConsistency, recentConsistency))`.
  The summary reports the strongest positive episode's score; it does not imply
  complete evidence for other replicas. Nonpositive findings omit this field.
- `oomKillIDs` on corroborated episodes, referencing the existing `evidence.oomKills`.
  A positive finding also adds `potential-memory-leak` to the resource's `notices`.

This diagnostic does not modify request/limit recommendations, sizing confidence,
or existing OOM adjustments. Its default two-hour history requirement is
independent of the default one-hour sizing guard. A caller can configure a longer
sizing minimum, allowing leak detection to report a pattern while sizing remains
blocked. Missing resource settings or incomplete inventory do not prevent this
diagnostic; ambiguous/stale workload identity and insufficient usage evidence do.
The normalized policy hash includes enabled detector settings. Enabling the leak
heuristic does not alter resource sizing; it has its own
`memoryLeak.detectorVersion` for cache invalidation.

Treat this as a **potential leak, not a diagnosis**. Growing useful allocations,
unbounded caches, increasing traffic, and allocator retention can look identical
in container memory metrics. Conversely, slow leaks, short OOM loops, long GC cycles,
or growth that started only recently may not pass these conservative thresholds.
No-pattern means no qualifying pattern in the supplied window, not proof of safety
or complete replica/OOM collection. Confirmation needs application/load context and
runtime diagnostics such as [heap profiles](https://go.dev/doc/diagnostics).
Comparing leak incidence across historical releases is left to callers; one result
only evaluates its selected release segment.

## Consumers

- [`dashboard-api-service`](https://github.com/kedify/dashboard-api-service)
  adapts stored Kedify telemetry or Prometheus-compatible results to normalized
  input.
- [`kedify/cli`](https://github.com/kedify/cli) links the same package for local
  and air-gapped analysis.

## Development

Run the tests with:

```sh
go test ./...
```

## License

Kedify-owned material is offered under the [Kedify Commercial Subscription
License 1.0](LICENSE) and [Public Source Addendum 1.0](PUBLIC_SOURCE_LICENSE).
This is source-available software. Production use requires an active Kedify
subscription covering Recommender, including when running locally or offline.
The terms permit source inspection, private builds and a 30-day evaluation;
subscribers may privately modify and compile covered source.

Include both Kedify texts and applicable third-party notices in distributions.
Submitted code requires a signed contribution assignment before acceptance.

### Decision traces and chart normalization

Resource analyses include an additive `decisionTrace` (version `1`) from detector
version `6`. It records the winning series/pod, aggregation method and source time,
previous-rollout attempts and rejections, and each request/limit calculation and
executed guard. Setting dispositions distinguish `recommended`, `retained`,
`disabled`, and `unavailable`. Numeric calculation values use the resource's native
units (CPU millicores, memory bytes); coefficients and relative changes are ratios.
Traces do not change sizing behavior or contain raw samples.

`analysis.NormalizeSamples(series, start, end)` exposes the same sample conversion
used by sizing, including CPU counter resets, duplicate handling, and timestamp
filtering. Chart consumers should use it before display-only downsampling; never
recompute recommendations from reduced chart data.

## Optional workload classification

```go
policy := analysis.DefaultPolicy()
policy.Classification = &analysis.ClassificationPolicy{}
output, err := analysis.Analyze(snapshot, policy)
```

`output.Classifications` contains one finding per container target with an ordered
`features` list and evidence for all eight detectors. Classification is disabled
by default and never changes resource recommendations or sizing notices. The
optional fields are additive to the existing input/output schemas; detector
version `2` identifies the rollout-scoped classification and runtime-aware
memory episodes independently of sizing.

Tags are `leader-election`, `high-variance-cpu`, `high-variance-memory`,
`oom-killed`, `memory-leak`, `cpu-throttled`, `has-http-traffic`, and `has-metrics`.
A finding has `detected`, `not-detected`, `insufficient-data`, or `unavailable`
status. An absent tag is not proof that the workload lacks that feature.

Adapters may supply `ContainerObservation.Classification` with attributed Lease
and endpoint observations, attributed OOM kills, and raw CPU throttling
counters. The analyzer performs no I/O. Lease/workload associations must come
from verified ownership or unambiguous holder identity; merely sharing a
namespace is insufficient. Endpoint observations must resolve the container.
HTTP metadata is heuristic; `MetricsVerified` requires a successful endpoint
response containing valid Prometheus/OpenMetrics samples. Adapters must not save
response bodies, credentials, or secret-bearing URLs in these observations.
`LeasesAvailable` distinguishes an observed empty Lease list from unavailable discovery.
Lease `ObservedAt` records when the source snapshot was taken so a short Lease
can be recognized even when metric collection outlasts its duration; zero uses
the analysis evaluation time. Discovery issues remain attached to the result.

Variance evaluates each current-release container lifetime separately over the
latest supplied 24 hours, excludes five minutes of warmup, and requires at least
30 minutes, 30 samples, and 70% coverage. A coefficient of variation of at least
0.5 and P95−P5 spread of at least 50 millicores or 32 MiB earns the resource tag.
Replicas and previous releases are never pooled. Memory-leak classification uses
the existing leak detector and its defaults. Attributed OOM kills split leak
episodes. With memory safety guards enabled, sizing also uses these events.

Each evaluated variance series exposes `mean`, `standardDeviation`, and `variance`
alongside `coefficientOfVariation` and `spread`. These are the time-weighted
population statistics used by the classifier, excluding gaps longer than three
sample cadences. CPU values use millicores, memory values use bytes, and variance
uses squared units. Zero-valued statistics remain present in JSON; insufficient
history produces no variance evidence. Consumers can display these values without
recalculating them from the input samples.

`CPUThrottlingObservation` supplies `Seconds`, `ThrottledPeriods`, and `Periods`
as optional `Series` lists with `Kind: SampleGauge`. Values are cumulative raw
counters for `container_cpu_cfs_throttled_seconds_total`,
`container_cpu_cfs_throttled_periods_total`, and `container_cpu_cfs_periods_total`,
not rates or millicores. Each list preserves workload UID, release, pod UID, and
container lifetime ID. `CounterIntervals` canonicalizes timestamps and excludes
resets and gaps exceeding three median cadences. A positive observed increment
assigns `cpu-throttled`. Evidence reports throttled seconds per observed second
and throttled-period percentage only over matching denominator intervals.
Seconds per second may exceed one; this does not estimate application latency.

Development, CI, and consumers of this module require Go 1.27.4 or later,
as specified in `go.mod`.

Run `GOTOOLCHAIN=go1.27.4 go test ./...` and
`GOTOOLCHAIN=go1.27.4 make lint` to validate changes. The lint version in the
Makefile follows the CI pin.

### ScaledObject recommendations

A numeric replica ceiling requires an owned, continuously limited HPA with ready workers, a stable target and fresh readings that agree on one count over five minutes. Supported inputs include CPU utilization, partition-bounded Kafka lag, verified managed HTTP measurements and the ready count of one literal RabbitMQ queue over HTTP. For RabbitMQ, use `QueueLength` with `excludeUnacknowledged: "true"`. The proposed increase assumes another worker can consume from that queue. Redis cardinality, an arbitrary query, a ratio or a forecast alone cannot establish parallel work.

The optional ScaledObject annotation `insights.kedify.io/max-safe-replicas` records a positive owner limit. Without it, review downstream capacity, quota and cost. A malformed limit or a count above an explicit limit leaves the setting open for investigation.

A repeated singleton Redis wait can suggest waking on the first item. Three comparable cold returns can suggest a longer scale-to-zero cooldown and show the extra idle time per return. A positive minimum can make an explicit cooldown redundant.

A minimum of zero can move to one after at least three measured cold returns with irregular idle gaps on a verified Redis list, RabbitMQ ready queue or supported Kafka lag trigger. The review shows how long workers stayed unready and how much observed idle time would carry the cost of a warm worker. The warm-worker suggestion requires that the shortest cooldown extension covering a majority of completed returns would already pay for at least two thirds of the sampled time at zero, including the current idle interval.

For a single whole-pod CPU utilization trigger, three consecutive load cycles of at least five minutes each can support lowering a positive minimum by one. All workers must be ready and the HPA must consistently request fewer. Even the observed peak, rounded upward and shared across one fewer worker, must fit the configured CPU target. The minimum stays at least one. Confidence describes the observations. Separate warnings explain idle cost or reduced spare capacity.


Reviewable edits include an evidence confidence score and explanation. For a ceiling, the score is 95 times the fraction of the window outside its largest sampling gap. RabbitMQ scores at most 85 because parallel consumption is assumed. For repeated activation or cooldown episodes, the score is 95 times the number of completed episodes divided by that number plus one. Structural cooldown removal scores 95. Scores are rounded down and describe observed support for the edit. Capacity and operational tradeoffs appear separately. Investigations omit the score.

### Comparable batch executions

The batch evaluator reviews the memory **request** of a digest-pinned, single-container worker running one completion with one Pod at a time and restart policy Never. For a CronJob or KEDA ScaledJob, set `insights.kedify.io/batch-input` on the Pod template to a stable, non-sensitive input class such as `pages-4096`. A Job label of the same name can identify a different input for that run. The review holds the current setting while mixed inputs are present at that template in the selected window. Use an empty class to collect investigations without numeric advice. An optional non-negative integer Pod annotation `insights.kedify.io/completed-work` records work explicitly reported by the workload when it succeeds. A standalone Job is its own owner and cannot provide three distinct Job UIDs.

A cohort contains one cluster, parent UID, admitted template revision, container and input class. A Job UID identifies an execution and a Pod UID identifies a Pod attempt. The revision includes the Pod template, its release labels and Job execution controls. The Agent normalizes controller labels and API defaults before hashing. The evaluator counts retries, failures, deadlines, missing memory and incomplete executions. It counts the entire queried window and retains up to 24 executions for inspection. It keeps the newest execution and examples of differing inputs or work when those cause a hold. Remaining slots prioritize the most recent comparable failures and deadlines, followed by incomplete runs, runs missing usage, and runs with a failed Pod, OOM or restart from the same cohort. Other recent executions fill any remaining slots. When a Pod UID is attributed to two Jobs and causes the hold, both Jobs stay in the detail list. Jobs without a UID cannot be joined, and a duplicate Job UID contributes only one detail row. Details appear newest first.

Three distinct, fully observed successful executions must each show a working set at least 25% above the current reservation. All comparable runs in the window must qualify. Each Pod must match the admitted container, have no observed retry or OOM and have measured scheduling, start and finish times. A current parent snapshot must match the revision. The proposal increases only the memory request by one step of at most 25% and stays below the existing finite memory limit. Read the observed completion-time range and compare it with subsequent runs. A larger reservation may increase scheduling delay. Requested byte-seconds and core-seconds cover measured container runtime. The evaluator estimates neither throughput nor cost.

The native source is `kedify_insights_batch_attempt`. The managed hourly adapter (kedify/dashboard-api-service#616) and the live KEDR adapter (kedify/kedr#20) call the same evaluator. KEDR needs this family in the selected Prometheus. A fresh owner snapshot and eligible per-Pod memory observations are required for an increase. Missing source data stays visible as a hold.
