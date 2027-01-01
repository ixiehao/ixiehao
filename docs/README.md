# Public repository verification

A read-only Git object scanner supports the shared CI checks for the ixiehao public repositories.

- Run locally: `python3 -B scripts/public_repo_guard.py --repository ixiehao/ixiehao --profile --ref HEAD`.
- Run the synthetic regression suite: `python3 -B scripts/test_public_repo_guard.py`.
- CI verifies the proposed Git tree and newly introduced commit objects, including personal home paths, known credential patterns, generated Python caches, document placement, and repository-local document links. It reports issue types without printing matched secrets.
- The scanner is pinned inside the reusable workflow; callers reference the maintained workflow. The job uses read-only repository permissions and does not execute project code or publish a website.
- Image checks inspect embedded textual metadata. Screenshot visual review, arbitrary secret formats, and external URL availability require separate checks. Historical commits are not rewritten.
