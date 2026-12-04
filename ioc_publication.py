"""Shared publication for approved IOC exports and scheduled provider feeds."""
import ioc_quality as quality
import severity as severity_mod
import threatintel


def publish(conn, source, records, *, fill_missing=False, provider=None):
    """Validate a bounded in-memory collection and stage writes in the caller's transaction."""
    provider = provider or source
    received, restricted, invalid = len(records), 0, 0
    eligible, blocked = {}, set()
    for row in records:
        if not isinstance(row, dict):
            invalid += 1
            continue
        try:
            kind, value = row.get("type"), row.get("value")
            key = (kind, threatintel.normalize_ioc(kind, value))
        except (ValueError, TypeError):
            invalid += 1
            continue
        tlp = row.get("tlp")
        if tlp not in ("WHITE", "CLEAR"):
            restricted += 1
            blocked.add(key)
            continue
        try:
            meta = {**quality.quality(row, "PROVIDER"), "tlp": tlp, "provider": provider}
            supplied = row.get("severity", "warning")
            if not isinstance(supplied, str):
                raise ValueError
            severity = severity_mod.normalize(supplied) or {
                "low": "notice", "medium": "warning", "high": "error",
            }.get(supplied.strip().lower())
            if not severity:
                raise ValueError
        except (TypeError, ValueError, AttributeError):
            invalid += 1
            continue
        if key in eligible:
            original, first, level = eligible[key]
            if first["tlp"] != tlp or original != value:
                blocked.add(key)
            if (first["confidence"], first["provenance"]) != (meta["confidence"], meta["provenance"]):
                first.update(confidence=None, provenance="CONFLICT")
            eligible[key] = original, first, min((severity, level), key=severity_mod.index_of)
        else:
            eligible[key] = value, meta, severity
    for key in blocked:
        eligible.pop(key, None)
    counts = {"received": received, "unique": len(eligible.keys() | blocked), "restricted": restricted, "invalid": invalid,
              "eligible": len(eligible), "created": 0, "existing": 0, "quality_refreshed": 0}
    threatintel.publication_lock(conn)
    for (kind, key), (original, meta, severity) in sorted(eligible.items()):
        old = threatintel.existing_indicator(conn, kind, key)
        if not old:
            ioc_id = conn.insert_returning_id(
                "INSERT INTO iocs(ioc_type,value,value_norm,source,severity,enabled,created_at) VALUES(?,?,?,?,?,1,?)",
                (kind, original, key, source, severity, quality.now().isoformat()))
            quality.put(conn, quality.quality_key(ioc_id), meta)
            counts["created"] += 1
            continue
        counts["existing"] += 1
        if not fill_missing or old["source"] != source or old["value"] != original:
            continue
        storage_key = quality.quality_key(old["id"])
        current = quality.get(conn, storage_key)
        if current.get("provider") != provider or current.get("tlp") != meta["tlp"]:
            continue
        updated = dict(current)
        if current.get("provenance") == "UNKNOWN" and meta["provenance"] == "PROVIDER":
            updated.update(confidence=meta["confidence"], provenance="PROVIDER")
        updated["enrichment"] = {**meta["enrichment"], **current.get("enrichment", {})}
        if updated != current:
            quality.put(conn, storage_key, updated)
            counts["quality_refreshed"] += 1
    counts["stored"] = counts["created"] + counts["existing"]
    return counts
