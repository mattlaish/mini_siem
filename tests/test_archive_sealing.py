"""Archive COPY consistency and durable catalog boundaries, real SQLite."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import stat

import pytest
import archive
import db
from listener import Storage, parse_syslog


@pytest.fixture
def archive_case(tmp_path):
    cfg = db.config_from_path(str(tmp_path / 'hot.sqlite3'))
    cfg['archive'].update(enabled=True, directory=str(tmp_path / 'new' / 'archive'),
                          hot_days=1, mode='copy')
    now = datetime(2026, 11, 29, tzinfo=timezone.utc)
    s = Storage(db_config=cfg)
    try:
        event = parse_syslog('original event', '192.0.2.2')
        event['received_at'] = (now - timedelta(days=2)).isoformat()
        log_id = s.insert_log(event, {'user': 'Straße'})
        yield s, cfg, now, log_id
    finally:
        s.close()


def count(s, table):
    return s.conn.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]


def test_copy_uses_single_snapshot_across_independent_writer(archive_case, monkeypatch):
    s, cfg, now, log_id = archive_case
    writer = db.connect(cfg)
    original = archive._load_fields
    def change_between_raw_and_fields(conn, ids):
        if conn is s.conn:
            writer.execute('UPDATE logs SET message=? WHERE id=?', ('new message', log_id))
            writer.execute('UPDATE log_fields SET value=?,value_norm=? WHERE log_id=?', ('new', 'new', log_id))
            writer.commit()
        return original(conn, ids)
    monkeypatch.setattr(archive, '_load_fields', change_between_raw_and_fields)
    try:
        result = archive.run_archive_cycle(s, cfg, now)
        assert not result['error'], result
        with open(result['segment_path'], 'rb') as f:
            assert f.read(16) == b'SQLite format 3\x00'
        ac = archive.open_archive(result['segment_path'])
        try:
            assert ac.execute('SELECT message FROM logs WHERE id=?', (log_id,)).fetchone()[0] == 'original event'
            assert ac.execute('SELECT value FROM log_fields WHERE log_id=?', (log_id,)).fetchone()[0] == 'Straße'
        finally: ac.close()
        assert s.conn.execute('SELECT message FROM logs WHERE id=?',(log_id,)).fetchone()[0]=='new message'
        assert s.conn.execute('SELECT value FROM log_fields WHERE log_id=?',(log_id,)).fetchone()[0]=='new'
    finally: writer.close()


def test_overlapping_copy_catalog_aborts_losing_transaction(archive_case, monkeypatch):
    s, cfg, now, log_id = archive_case
    other = Storage(db_config=cfg)
    original = archive._sync_sealed_segment
    other_result = []
    def overlap(*args):
        original(*args)
        if not other_result:
            other_result.append(None)
            other_result[0] = archive.run_archive_cycle(other, cfg, now)
    monkeypatch.setattr(archive, '_sync_sealed_segment', overlap)
    try:
        result = archive.run_archive_cycle(s, cfg, now)
        assert not other_result[0]['error'], other_result
        assert result['error'] and result['archived_events']==0 and result['hot_evicted']==0
        assert count(s,'logs') == count(s,'archive_segments') == count(s,'archive_occurrence_catalog') == 1
        row=s.conn.execute('SELECT segment_id FROM archive_occurrence_catalog WHERE log_id=?',(log_id,)).fetchone()
        assert row[0] == other_result[0]['segment_id']
        assert Path(result['partial_segment']).is_file()  # uncataloged evidence retained
        retry=archive.run_archive_cycle(s,cfg,now)
        assert not retry['error'] and retry['archived_events']==0
    finally: other.close()


@pytest.mark.parametrize('mode',['copy','move'])
def test_seal_sync_failure_leaves_hot_and_no_catalog(archive_case,monkeypatch,mode):
    s,cfg,now,_=archive_case
    cfg['archive']['mode']=mode
    def fail(*args): raise OSError('injected seal sync failure')
    monkeypatch.setattr(archive,'_sync_sealed_segment',fail)
    r=archive.run_archive_cycle(s,cfg,now)
    assert 'seal sync failure' in r['error'] and not r['hot_evicted']
    assert count(s,'logs')==1 and count(s,'archive_segments')==count(s,'archive_occurrence_catalog')==0


def test_existing_copy_sync_failure_blocks_move(archive_case,monkeypatch):
    s,cfg,now,_=archive_case
    assert not archive.run_archive_cycle(s,cfg,now)['error']
    cfg['archive']['mode']='move'
    def fail(*args): raise OSError('injected existing sync failure')
    monkeypatch.setattr(archive,'_sync_sealed_segment',fail)
    r=archive.run_archive_cycle(s,cfg,now)
    assert 'existing sync failure' in r['error'] and not r['hot_evicted_existing']
    assert count(s,'logs')==count(s,'archive_segments')==count(s,'archive_occurrence_catalog')==1


def test_copy_to_move_preserves_hot_evidence_when_fields_changed(archive_case):
    storage, config, now, log_id = archive_case
    assert not archive.run_archive_cycle(storage, config, now)["error"]
    storage.conn.execute(
        "UPDATE log_fields SET value=?, value_norm=? WHERE log_id=?",
        ("changed", "changed", log_id),
    )
    storage.conn.commit()
    config["archive"]["mode"] = "move"
    move = archive.run_archive_cycle(storage, config, now)
    assert move["hot_evicted_existing"] == 0
    assert "content mismatch" in move["error"]
    assert count(storage, "logs") == 1


def test_move_reports_eviction_only_after_catalog_commit(archive_case,monkeypatch):
    s,cfg,now,_=archive_case
    cfg['archive']['mode']='move'
    original=db.runtime_stat_upsert
    def fail(conn,key,*args,**kwargs):
        if key=='archive_status': raise RuntimeError('injected post-delete failure')
        return original(conn,key,*args,**kwargs)
    monkeypatch.setattr(db,'runtime_stat_upsert',fail)
    r=archive.run_archive_cycle(s,cfg,now)
    assert 'post-delete failure' in r['error'] and not r['hot_evicted']
    assert count(s,'logs')==1 and count(s,'archive_segments')==count(s,'archive_occurrence_catalog')==0


def test_sync_files_and_new_directory_entries(tmp_path,monkeypatch):
    root=tmp_path/'new'; d=root/'archive'; d.mkdir(parents=True)
    segment=d/'segment'; manifest=d/'manifest'
    segment.write_bytes(b'payload');manifest.write_bytes(b'meta')
    real=os.fsync; synced=[]
    def observe(fd):
        synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        return real(fd)
    monkeypatch.setattr(os,'fsync',observe)
    archive._sync_sealed_segment(segment,manifest,[d,root])
    assert synced == [False, False] + ([] if os.name == 'nt' else [True, True, True])
