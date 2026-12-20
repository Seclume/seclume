import unittest

import cache_cleanup


def cache(key, ref, created, size=700 * 1048576, ident=None):
    return {"id": ident or hash((key, ref, created)), "key": key, "ref": ref,
            "created_at": created, "size_in_bytes": size}


class CacheCleanupTest(unittest.TestCase):
    def test_a_closed_pull_requests_caches_go(self):
        caches = [cache("m2-Linux-X64-aaa", "refs/pull/1/merge", "2026-12-01")]
        self.assertEqual(["pull request #1 is closed"],
                         [why for _, why in cache_cleanup.doomed(caches, lambda n: False)])

    def test_an_open_one_keeps_its_newest_fill_per_platform(self):
        caches = [cache("m2-Linux-X64-old", "refs/pull/2/merge", "2026-12-01T10:00:00Z"),
                  cache("m2-Linux-X64-new", "refs/pull/2/merge", "2026-12-02T10:00:00Z"),
                  cache("m2-macOS-ARM64-old", "refs/pull/2/merge", "2026-12-01T10:00:00Z")]
        gone = [c["key"] for c, _ in cache_cleanup.doomed(caches, lambda n: True)]
        self.assertEqual(["m2-Linux-X64-old"], gone)

    def test_the_order_of_the_listing_does_not_matter(self):
        caches = [cache("m2-Linux-X64-new", "refs/pull/2/merge", "2026-12-02T10:00:00Z"),
                  cache("m2-Linux-X64-old", "refs/pull/2/merge", "2026-12-01T10:00:00Z")]
        gone = [c["key"] for c, _ in cache_cleanup.doomed(caches, lambda n: True)]
        self.assertEqual(["m2-Linux-X64-old"], gone)

    def test_main_and_other_caches_are_never_touched(self):
        caches = [cache("m2-Linux-X64-aaa", "refs/heads/main", "2026-12-01"),
                  cache("maven-wrapper-x", "refs/pull/3/merge", "2026-12-01"),
                  cache("m2-Linux-X64-bbb", "refs/heads/release", "2026-12-01")]
        # An open pull request's cache that is not an m2- fill stays.
        self.assertEqual([], cache_cleanup.doomed(caches, lambda n: True))


if __name__ == "__main__":
    unittest.main()
