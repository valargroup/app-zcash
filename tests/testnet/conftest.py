import pytest

# The import applies the git-worktree patch and registers the fixture.
from suite_conftest import deterministic_rng_fixture, supported_devices  # noqa: F401

# Pull all features from the base ragger conftest using the overridden configuration
pytest_plugins = ("ragger.conftest.base_conftest",)

additional_speculos_arguments = deterministic_rng_fixture("zcash-testnet-tests")


@pytest.fixture
def review_pages(backend, monkeypatch):
    pages = []
    compare = backend.compare_screen_with_text

    def capture(pattern):
        events = backend.get_current_screen_content()["events"]
        page = " ".join(" ".join(event["text"] for event in events).split())
        if page and (not pages or pages[-1] != page):
            pages.append(page)
        return compare(pattern)

    monkeypatch.setattr(backend, "compare_screen_with_text", capture)
    return pages
