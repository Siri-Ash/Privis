from pathlib import Path
import os
import pytest
from privis_collector.onboarding import write_config, profile_values, secure_directory
from privis_collector.config import Settings

def test_config_written_with_restrictive_posix_permissions(tmp_path):
    target=tmp_path/"etc"/"privis"/".env"
    write_config({"SAAS_BASE_URL":"https://ingest.example","API_KEY":"secret-value","COLLECTOR_ID":"node-01"},target)
    assert "secret-value" in target.read_text()
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600
        assert target.parent.stat().st_mode & 0o777 == 0o700

def test_config_refuses_overwrite_without_force(tmp_path):
    target=tmp_path/".env"
    write_config({"API_KEY":"one"},target)
    with pytest.raises(FileExistsError):
        write_config({"API_KEY":"two"},target)

def test_profile_defaults_are_explicit():
    assert profile_values("docker")["DOCKER_LOGS_ENABLED"] == "true"
    assert profile_values("web")["APPLICATION_LOG_GLOB"].startswith("/var/log/nginx")
    with pytest.raises(ValueError):
        profile_values("not-a-profile")

def test_config_loads_dotenv_values(tmp_path):
    target=tmp_path/".env"
    write_config({"SAAS_BASE_URL":"https://ingest.example","API_KEY":"abc123","COLLECTOR_ID":"node-01"},target)
    cfg=Settings(_env_file=target)
    assert cfg.saas_base_url=="https://ingest.example"
    assert cfg.api_key=="abc123"
    assert cfg.collector_id=="node-01"


def test_config_preserves_semicolon_log_globs(tmp_path):
    target=tmp_path/".env"
    value="/var/log/nginx/*.log;/var/log/apache2/*.log"
    write_config({"APPLICATION_LOG_GLOB":value},target)
    cfg=Settings(_env_file=target)
    assert cfg.application_log_glob == value


def test_base_url_must_be_origin_not_api_path():
    cfg=Settings(saas_base_url="https://ingest.example/api",api_key="abc",collector_id="node-01")
    with pytest.raises(ValueError,match="origin only"):
        cfg.validate_live()
