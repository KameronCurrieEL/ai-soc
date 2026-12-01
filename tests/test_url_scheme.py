"""URLs from .env are only ever fetched over http(s).

urllib's urlopen also accepts file:// (and ftp://), so a mistyped or malicious
OLLAMA_URL / WAZUH_*_URL could make the app read local files. Found by bandit (B310).
"""

import pytest

from soc.ai.llm import OllamaLLM
from soc.checks import check_ollama, require_web_url
from soc.wazuh.client import request_json


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "https://localhost:9200/x", "HTTPS://Host:1"])
def test_http_and_https_are_allowed(url):
    assert require_web_url(url) == url


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://host/x", "localhost:11434", "", "javascript:x"])
def test_other_schemes_are_refused(url):
    with pytest.raises(ValueError, match="http"):
        require_web_url(url)


def test_llm_refuses_file_url_before_any_request():
    llm = OllamaLLM(url="file:///etc", model="m")
    with pytest.raises(ValueError):
        llm.complete("s", "u")
    with pytest.raises(ValueError):
        list(llm.stream([{"role": "user", "content": "x"}]))


def test_wazuh_client_refuses_file_url():
    with pytest.raises(ValueError):
        request_json("file:///etc/passwd")


def test_health_check_reports_bad_scheme_instead_of_crashing():
    result = check_ollama("file:///etc", "m")
    assert not result.ok and "http" in result.detail
