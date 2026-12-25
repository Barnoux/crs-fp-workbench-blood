import os
from types import SimpleNamespace


def test_sweep_staging_removes_only_expired_files(tmp_path, monkeypatch):
    from app import main

    staging = tmp_path / "staging"
    staging.mkdir()
    fresh = staging / "fresh.json"
    fresh.write_text("{}")
    expired = staging / "expired.json"
    expired.write_text("{}")
    boundary = staging / "boundary.json"
    boundary.write_text("{}")
    broken = staging / "broken.json"
    try:
        broken.symlink_to(tmp_path / "missing.json")
    except OSError:
        # Windows without the symlink privilege (Developer Mode off) refuses
        # symlink creation (WinError 1314). The unreadable-entry case cannot
        # be constructed there; the non-file case below still exercises the
        # sweep's OSError tolerance.
        broken = None
    old_directory = staging / "old-directory.json"
    old_directory.mkdir()
    old_text = staging / "notes.txt"
    old_text.write_text("keep me")

    now = 2_000_000_000
    os.utime(fresh, (now, now))
    os.utime(expired, (now - 120, now - 120))
    os.utime(boundary, (now - 60, now - 60))
    os.utime(old_directory, (now - 120, now - 120))
    os.utime(old_text, (now - 120, now - 120))
    monkeypatch.setattr(main, "STAGING_DIR", str(staging))
    monkeypatch.setattr(main, "time", SimpleNamespace(time=lambda: now))

    main._sweep_staging(max_age_s=60)

    assert fresh.exists()
    assert not expired.exists()
    assert boundary.exists()  # exactly max_age_s is not yet expired
    # Unreadable entries and non-files are ignored rather than crashing startup.
    if broken is not None:
        assert broken.is_symlink()
    assert old_directory.exists()
    assert old_text.exists()  # only JSON picker stashes are disposable


def test_sweep_staging_ignores_a_missing_directory(tmp_path, monkeypatch):
    from app import main

    missing = tmp_path / "missing"
    monkeypatch.setattr(main, "STAGING_DIR", str(missing))

    main._sweep_staging()

    assert not missing.exists()
