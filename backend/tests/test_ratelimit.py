from qazaqshield.services.ratelimit import MemoryRateLimiter, RedisRateLimiter


def test_memory_limiter_window() -> None:
    rl = MemoryRateLimiter()
    results = [rl.hit("k", 3).allowed for _ in range(5)]
    assert results == [True, True, True, False, False]
    assert rl.hit("other", 3).allowed


def test_redis_down_falls_back_instead_of_failing() -> None:
    rl = RedisRateLimiter("redis://127.0.0.1:1/0")  # nothing listens on port 1
    d = rl.hit("k", 2)
    assert d.allowed
    assert d.limit == 2
    assert [rl.hit("k", 2).allowed for _ in range(2)] == [True, False]


def test_full_table_prunes_once_per_window_and_uses_overflow() -> None:
    lim = MemoryRateLimiter(max_keys=3)
    for i in range(3):
        assert lim.hit(f"k{i}", limit=5).allowed
    for i in range(3, 200):
        lim.hit(f"k{i}", limit=5)
    # One prune for the whole window, not one per call.
    assert lim.prunes == 1
    # Known keys keep their own counters.
    assert lim.hit("k0", limit=5).remaining == 3
    # New keys share the overflow counter, which is exhausted by now.
    assert not lim.hit("brand-new", limit=5).allowed
