"""
Anomaly Correlation and Clustering Service
==========================================
Takes single, isolated anomalies from the detection pipeline and groups
them into Incident Clusters to track lateral movement and kill chain
progression across entities.

Algorithm overview
------------------
1. Inverted Index & Temporal Prune  — find clusters that share entities
   with the candidate and are within the temporal window.
2. Multi-Dimensional Scoring        — score each candidate cluster on
   temporal proximity, entity overlap, and kill-chain coherence.
3. Cluster Construction             — merge into the best scoring cluster
   or create a new singleton cluster.
"""

from datetime import datetime, timezone, timedelta
from typing import List, Optional, Set

from pydantic import BaseModel, Field


# ── Data Structures ────────────────────────────────────────────────────────────

class CandidateAnomaly(BaseModel):
    id: str
    timestamp: datetime
    entity: str
    related_entities: List[str] = Field(default_factory=list)
    kill_chain_phase: str = "unknown"
    anomaly_score: float = 0.0


class Cluster(BaseModel):
    cluster_id: str
    created_at: datetime
    time_from: datetime
    time_to: datetime
    entity_ids: Set[str] = Field(default_factory=set)
    anomaly_ids: List[str] = Field(default_factory=list)
    anomalies: List[CandidateAnomaly] = Field(default_factory=list)

    # Contract Scoring Fields (persisted during correlation)
    anomaly_score: float = 0.0
    coherence_score: float = 0.0
    temporal_score: float = 0.0
    entity_overlap_score: float = 0.0

    # Optional Contract Fields
    detected_tactics: Set[str] = Field(default_factory=set)
    features: dict = Field(default_factory=dict)


# ── MITRE ATT&CK Kill Chain Ranks ─────────────────────────────────────────────

KILL_CHAIN_RANKS: dict[str, int] = {
    "reconnaissance":       1,
    "resource_development": 2,
    "initial_access":       3,
    "execution":            4,
    "persistence":          5,
    "privilege_escalation": 6,
    "defense_evasion":      7,
    "credential_access":    8,
    "discovery":            9,
    "lateral_movement":     10,
    "collection":           11,
    "command_and_control":  12,
    "exfiltration":         13,
    "impact":               14,
    "unknown":              0,
}


# ── Helpers ────────────────────────────────────────────────────────────────────

def _entity_set(anomaly: CandidateAnomaly) -> set[str]:
    return {anomaly.entity} | set(anomaly.related_entities)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


# ── Correlation Engine ─────────────────────────────────────────────────────────

class CorrelationEngine:
    """
    Stateless engine that correlates a new CandidateAnomaly against an
    in-memory list of Cluster objects and either merges it into the best
    matching cluster or creates a new singleton cluster.

    Parameters
    ----------
    temporal_window_hours : float
        Maximum age (relative to the candidate's timestamp vs cluster's time_to)
        for a cluster to be considered.
    similarity_threshold : float
        Minimum final score required to merge into an existing cluster.
    w_temporal, w_entity, w_coherence : float
        Weights for the three scoring dimensions (must sum to 1.0).
    proximity_perfect_minutes : float
        Time delta within which temporal score is clamped to 1.0.
    """

    def __init__(
        self,
        temporal_window_hours: float = 4.0,
        similarity_threshold: float = 0.60,
        w_temporal: float = 0.3,
        w_entity: float = 0.3,
        w_coherence: float = 0.4,
        proximity_perfect_minutes: float = 10.0,
    ) -> None:
        self.temporal_window_hours = temporal_window_hours
        self.similarity_threshold = similarity_threshold
        self.w_temporal = w_temporal
        self.w_entity = w_entity
        self.w_coherence = w_coherence
        self.proximity_perfect_minutes = proximity_perfect_minutes

    # ── Phase 1 ───────────────────────────────────────────────────────────────

    def get_candidate_clusters(
        self,
        candidate: CandidateAnomaly,
        clusters: List[Cluster],
    ) -> List[Cluster]:
        """
        Return clusters that share at least one entity with the candidate
        AND whose time_to falls within the temporal window.
        """
        candidate_entities = _entity_set(candidate)
        window = timedelta(hours=self.temporal_window_hours)
        candidate_ts = _ensure_utc(candidate.timestamp)

        pruned: List[Cluster] = []
        for cluster in clusters:
            cluster_time_to = _ensure_utc(cluster.time_to)
            if abs(candidate_ts - cluster_time_to) > window:
                continue
            if candidate_entities & cluster.entity_ids:
                pruned.append(cluster)

        return pruned

    # ── Phase 2 ───────────────────────────────────────────────────────────────

    def _score_temporal(self, candidate: CandidateAnomaly, cluster: Cluster) -> float:
        """Linear decay: 1.0 within proximity window, 0.0 at temporal boundary."""
        candidate_ts = _ensure_utc(candidate.timestamp)
        cluster_time_to = _ensure_utc(cluster.time_to)

        diff_minutes = abs((candidate_ts - cluster_time_to).total_seconds()) / 60.0
        window_minutes = self.temporal_window_hours * 60.0

        if diff_minutes <= self.proximity_perfect_minutes:
            return 1.0
        if diff_minutes >= window_minutes:
            return 0.0
        return 1.0 - (diff_minutes - self.proximity_perfect_minutes) / (
            window_minutes - self.proximity_perfect_minutes
        )

    def _score_entity_overlap(self, candidate: CandidateAnomaly, cluster: Cluster) -> float:
        """Shared entities / candidate entities."""
        candidate_entities = _entity_set(candidate)
        if not candidate_entities:
            return 0.0
        return len(candidate_entities & cluster.entity_ids) / len(candidate_entities)

    def _score_kill_chain_coherence(self, candidate: CandidateAnomaly, cluster: Cluster) -> float:
        """
        Fraction of chronological transitions where kill-chain rank is
        non-decreasing (attacker progresses forward through the kill chain).
        """
        combined = sorted(
            cluster.anomalies + [candidate],
            key=lambda a: _ensure_utc(a.timestamp),
        )
        n = len(combined)
        if n <= 1:
            return 1.0

        forward = sum(
            1
            for i in range(n - 1)
            if KILL_CHAIN_RANKS.get(combined[i + 1].kill_chain_phase, 0)
            >= KILL_CHAIN_RANKS.get(combined[i].kill_chain_phase, 0)
        )
        return forward / (n - 1)

    def score_candidate_against_cluster(
        self,
        candidate: CandidateAnomaly,
        cluster: Cluster,
    ) -> dict:
        """Return a breakdown dict with each sub-score and the weighted final score."""
        s_temporal  = self._score_temporal(candidate, cluster)
        s_entity    = self._score_entity_overlap(candidate, cluster)
        s_coherence = self._score_kill_chain_coherence(candidate, cluster)

        final = (
            s_temporal  * self.w_temporal
            + s_entity  * self.w_entity
            + s_coherence * self.w_coherence
        )
        return {
            "temporal":  s_temporal,
            "entity":    s_entity,
            "coherence": s_coherence,
            "final":     final,
        }

    # ── Phase 3 ───────────────────────────────────────────────────────────────

    def process_anomaly(
        self,
        candidate: CandidateAnomaly,
        clusters: List[Cluster],
    ) -> tuple[Cluster, List[Cluster]]:
        """
        Assign the candidate to the best matching cluster (if score ≥ threshold)
        or create a new singleton cluster.

        Returns
        -------
        (matched_or_new_cluster, updated_clusters_list)
        """
        # Phase 1 — prune
        candidate_clusters = self.get_candidate_clusters(candidate, clusters)

        # Phase 2 — score
        scored: List[tuple[Cluster, dict]] = [
            (cluster, self.score_candidate_against_cluster(candidate, cluster))
            for cluster in candidate_clusters
        ]

        # Phase 3 — merge or create
        best_cluster: Optional[Cluster] = None
        best_scores: Optional[dict] = None

        if scored:
            best_cluster, best_scores = max(scored, key=lambda x: x[1]["final"])

        if best_cluster is not None and best_scores["final"] >= self.similarity_threshold:
            # Merge into existing cluster
            n_prev = len(best_cluster.anomalies)
            best_cluster.anomalies.append(candidate)
            best_cluster.anomaly_ids.append(candidate.id)
            best_cluster.time_to = max(
                _ensure_utc(best_cluster.time_to), _ensure_utc(candidate.timestamp)
            )
            best_cluster.entity_ids = best_cluster.entity_ids | _entity_set(candidate)
            # Running average for temporal and entity overlap (coherence is already whole-cluster)
            best_cluster.temporal_score = (
                (best_cluster.temporal_score * n_prev + best_scores["temporal"]) / (n_prev + 1)
            )
            best_cluster.entity_overlap_score = (
                (best_cluster.entity_overlap_score * n_prev + best_scores["entity"]) / (n_prev + 1)
            )
            best_cluster.coherence_score = best_scores["coherence"]
            best_cluster.anomaly_score = max(best_cluster.anomaly_score, candidate.anomaly_score)
            if candidate.kill_chain_phase != "unknown":
                best_cluster.detected_tactics = best_cluster.detected_tactics | {candidate.kill_chain_phase}
            return best_cluster, clusters

        # New singleton cluster
        candidate_ts = _ensure_utc(candidate.timestamp)
        new_tactics: Set[str] = (
            {candidate.kill_chain_phase} if candidate.kill_chain_phase != "unknown" else set()
        )
        new_cluster = Cluster(
            cluster_id=f"cl_{candidate.id}",
            created_at=candidate_ts,
            time_from=candidate_ts,
            time_to=candidate_ts,
            entity_ids=_entity_set(candidate),
            anomaly_ids=[candidate.id],
            anomalies=[candidate],
            anomaly_score=candidate.anomaly_score,
            coherence_score=1.0,
            temporal_score=1.0,
            entity_overlap_score=1.0,
            detected_tactics=new_tactics,
        )
        clusters.append(new_cluster)
        return new_cluster, clusters


# ── CLI Test Harness ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    BASE = datetime(2026, 3, 28, 10, 0, 0, tzinfo=timezone.utc)

    engine = CorrelationEngine()

    # ── Mock existing clusters ──────────────────────────────────────────────────

    cluster_a = Cluster(
        cluster_id="cluster-alpha",
        created_at=BASE,
        time_from=BASE,
        time_to=BASE + timedelta(minutes=20),
        anomalies=[
            CandidateAnomaly(
                id="a-001",
                timestamp=BASE,
                entity="source.ip::192.168.1.5",
                related_entities=["user.name::jsmith"],
                kill_chain_phase="initial_access",
                anomaly_score=0.82,
            )
        ],
        anomaly_ids=["a-001"],
        entity_ids={"source.ip::192.168.1.5", "user.name::jsmith"},
        anomaly_score=0.82,
        coherence_score=1.0,
        temporal_score=1.0,
        entity_overlap_score=1.0,
        detected_tactics={"initial_access"},
    )

    cluster_b = Cluster(
        cluster_id="cluster-beta",
        created_at=BASE - timedelta(hours=1),
        time_from=BASE - timedelta(hours=1),
        time_to=BASE - timedelta(minutes=45),
        anomalies=[
            CandidateAnomaly(
                id="b-001",
                timestamp=BASE - timedelta(hours=1),
                entity="user.name::admin",
                related_entities=["dest.ip::10.0.0.50"],
                kill_chain_phase="discovery",
                anomaly_score=0.71,
            )
        ],
        anomaly_ids=["b-001"],
        entity_ids={"user.name::admin", "dest.ip::10.0.0.50"},
        anomaly_score=0.71,
        coherence_score=1.0,
        temporal_score=1.0,
        entity_overlap_score=1.0,
        detected_tactics={"discovery"},
    )

    mock_clusters = [cluster_a, cluster_b]

    # ── New candidate anomaly ───────────────────────────────────────────────────

    candidate = CandidateAnomaly(
        id="c-new-001",
        timestamp=BASE + timedelta(minutes=25),
        entity="source.ip::192.168.1.5",           # shares IP with cluster_a
        related_entities=["dest.ip::203.0.113.99"],
        kill_chain_phase="exfiltration",
        anomaly_score=0.91,
    )

    # ── Run ─────────────────────────────────────────────────────────────────────

    print("=" * 60)
    print("CRIB-EYE  |  Correlation Engine — Test Run")
    print("=" * 60)
    print(f"\nCandidate : {candidate.id}")
    print(f"  entity  : {candidate.entity}")
    print(f"  phase   : {candidate.kill_chain_phase}  (rank {KILL_CHAIN_RANKS.get(candidate.kill_chain_phase, 0)})")
    print(f"  score   : {candidate.anomaly_score}")
    print(f"  ts      : {candidate.timestamp.isoformat()}")

    # Phase 1
    pruned = engine.get_candidate_clusters(candidate, mock_clusters)
    print(f"\n── Phase 1: Pruned Candidate Clusters ({len(pruned)} of {len(mock_clusters)}) ──")
    for c in pruned:
        print(f"  [{c.cluster_id}]  time_to={c.time_to.isoformat()}  entity_ids={c.entity_ids}")

    # Phase 2
    print("\n── Phase 2: Scoring ──")
    for cluster in pruned:
        scores = engine.score_candidate_against_cluster(candidate, cluster)
        print(f"\n  Cluster : {cluster.cluster_id}")
        print(f"    Temporal  Proximity  (×{engine.w_temporal}) : {scores['temporal']:.4f}  → {scores['temporal'] * engine.w_temporal:.4f}")
        print(f"    Entity    Overlap    (×{engine.w_entity}) : {scores['entity']:.4f}  → {scores['entity'] * engine.w_entity:.4f}")
        print(f"    KillChain Coherence  (×{engine.w_coherence}) : {scores['coherence']:.4f}  → {scores['coherence'] * engine.w_coherence:.4f}")
        print(f"    ─────────────────────────────────────────")
        print(f"    Final Score                      : {scores['final']:.4f}  (threshold {engine.similarity_threshold})")

    # Phase 3
    result_cluster, _ = engine.process_anomaly(candidate, mock_clusters)

    print("\n── Phase 3: Decision ──")
    if result_cluster.cluster_id in {cluster_a.cluster_id, cluster_b.cluster_id}:
        print(f"  MERGED → existing cluster [{result_cluster.cluster_id}]")
    else:
        print(f"  NEW    → singleton cluster [{result_cluster.cluster_id}]")

    print(f"\n  Cluster now contains {len(result_cluster.anomalies)} anomaly/anomalies:")
    for a in result_cluster.anomalies:
        print(f"    {a.id}  phase={a.kill_chain_phase}  entity={a.entity}")
    print(f"  entity_ids       : {result_cluster.entity_ids}")
    print(f"  anomaly_ids      : {result_cluster.anomaly_ids}")
    print(f"  detected_tactics : {result_cluster.detected_tactics}")
    print(f"  anomaly_score    : {result_cluster.anomaly_score}")
    print(f"  coherence_score  : {result_cluster.coherence_score}")
    print(f"  temporal_score   : {result_cluster.temporal_score}")
    print(f"  entity_overlap   : {result_cluster.entity_overlap_score}")
    print(f"  time_from        : {result_cluster.time_from.isoformat()}")
    print(f"  time_to          : {result_cluster.time_to.isoformat()}")
    print("=" * 60)
