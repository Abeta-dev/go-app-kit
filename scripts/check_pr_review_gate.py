#!/usr/bin/env python3
"""GitHub PR review-gate evaluator for Module Code-Owner Agent Review.

Prevents automated rubber-stamp approvals whenever a PR still has:
  1. Unresolved, non-outdated review threads.
  2. Active CHANGES_REQUESTED reviews from non-bot reviewers.
  3. Non-dismissed reviews on the current headRefOid containing blocking markers
     (NEEDS FIXES, VERDICT: BLOCK, **[P0, **[P1) without a newer clearance review
     on the exact same headRefOid (MERGE-READY, 0 P0 + 0 P1, or LGTM).
  4. Any failed ruthless-pr-audit check run on the current headRefOid.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Any

BOT_MARKER = "<!-- abeta-module-agent-review -->"
DISMISS_REASON = "Dismissed: unresolved review threads or NEEDS FIXES self-review on HEAD"
HOLD_HEADING = "## 🛡️ Module Code-Owner Agent Review: ⏸️ HOLD — Unresolved Review Findings"
PASS_HEADING = "## 🛡️ Module Code-Owner Agent Review: ✅ STATIC & MODULE GATES PASSED (0 Unresolved Threads)"

BLOCKING_MARKER_RE = re.compile(
    r"(?:NEEDS\s+FIXES|VERDICT:\s*BLOCK|\*\*\[P0\b|\*\*\[P1\b)",
    re.IGNORECASE,
)
HARD_BLOCK_RE = re.compile(r"(?:NEEDS\s+FIXES|VERDICT:\s*BLOCK)", re.IGNORECASE)
ZERO_P0_RE = re.compile(r"\b0\s+P0\b", re.IGNORECASE)
ZERO_P1_RE = re.compile(r"\b0\s+P1\b", re.IGNORECASE)
LGTM_RE = re.compile(r"\bLGTM\b", re.IGNORECASE)

PR_THREADS_QUERY = """
query($owner: String!, $name: String!, $pr: Int!, $threadCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      headRefOid
      reviewThreads(first: 100, after: $threadCursor) {
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          id
          isResolved
          isOutdated
          path
          line
          comments(first: 1) {
            nodes {
              url
              author {
                __typename
                login
              }
            }
          }
        }
      }
      latestOpinionatedReviews(first: 100) {
        nodes {
          databaseId
          state
          submittedAt
          author {
            __typename
            login
          }
        }
      }
      reviews(last: 100) {
        nodes {
          databaseId
          state
          submittedAt
          body
          commit {
            oid
          }
          author {
            __typename
            login
          }
        }
      }
    }
  }
}
"""


def run_gh(args: list[str]) -> str:
    proc = subprocess.run(
        ["gh"] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:4])} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def is_bot_author(author: dict[str, Any] | None) -> bool:
    if not author:
        return False
    if author.get("__typename") == "Bot":
        return True
    login = (author.get("login") or "").lower()
    return login.endswith("[bot]") or login in {"github-actions", "github-actions[bot]"}


def is_module_agent_review(review: dict[str, Any]) -> bool:
    body = review.get("body") or ""
    if BOT_MARKER in body:
        return True
    login = ((review.get("author") or {}).get("login") or "").lower()
    return login in {"github-actions", "github-actions[bot]"}


def is_clearance_review(body: str) -> bool:
    if not body or HARD_BLOCK_RE.search(body):
        return False
    upper = body.upper()
    if "MERGE-READY" in upper or LGTM_RE.search(body):
        return True
    return bool(ZERO_P0_RE.search(body) and ZERO_P1_RE.search(body))


def is_blocking_review(body: str) -> bool:
    if not body or is_clearance_review(body):
        return False
    return bool(BLOCKING_MARKER_RE.search(body))


def fetch_pr_state(owner: str, name: str, pr_number: int) -> dict[str, Any]:
    threads: list[dict[str, Any]] = []
    latest_opinionated: list[dict[str, Any]] = []
    reviews: list[dict[str, Any]] = []
    head_sha = ""
    cursor: str | None = None

    while True:
        cmd = [
            "api",
            "graphql",
            "-f",
            f"query={PR_THREADS_QUERY}",
            "-f",
            f"owner={owner}",
            "-f",
            f"name={name}",
            "-F",
            f"pr={pr_number}",
        ]
        if cursor:
            cmd.extend(["-f", f"threadCursor={cursor}"])
        data = json.loads(run_gh(cmd))
        pr = ((data.get("data") or {}).get("repository") or {}).get("pullRequest")
        if not pr:
            raise RuntimeError(f"PR #{pr_number} not found in {owner}/{name}")
        if not head_sha:
            head_sha = pr.get("headRefOid") or ""
            latest_opinionated = (pr.get("latestOpinionatedReviews") or {}).get("nodes") or []
            reviews = (pr.get("reviews") or {}).get("nodes") or []
        rt = pr.get("reviewThreads") or {}
        threads.extend(rt.get("nodes") or [])
        page_info = rt.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not cursor:
            break

    return {
        "headRefOid": head_sha,
        "reviewThreads": threads,
        "latestOpinionatedReviews": latest_opinionated,
        "reviews": reviews,
    }


def fetch_check_runs(owner: str, name: str, head_sha: str) -> list[dict[str, Any]]:
    if not head_sha:
        return []
    raw = run_gh(["api", "--paginate", "--slurp", f"repos/{owner}/{name}/commits/{head_sha}/check-runs?per_page=100"])
    pages = json.loads(raw)
    runs: list[dict[str, Any]] = []
    for page in pages:
        if isinstance(page, dict):
            runs.extend(page.get("check_runs") or [])
    return runs


def collect_failed_audit_checks(check_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    latest_by_name: dict[str, dict[str, Any]] = {}
    for cr in check_runs:
        name = (cr.get("name") or "").strip()
        lower = name.lower()
        if "ruthless-pr-audit" not in lower and "ruthless static pr audit" not in lower:
            continue
        prev = latest_by_name.get(name)
        if prev is None or int(cr.get("id") or 0) > int(prev.get("id") or 0):
            latest_by_name[name] = cr

    failed: list[dict[str, Any]] = []
    for name, cr in sorted(latest_by_name.items()):
        if cr.get("status") == "completed" and cr.get("conclusion") not in {"success", "neutral", "skipped"}:
            failed.append(
                {
                    "id": cr.get("id"),
                    "name": name,
                    "conclusion": cr.get("conclusion"),
                    "url": cr.get("html_url") or "",
                }
            )
    return failed


def evaluate_review_gate(pr_state: dict[str, Any], check_runs: list[dict[str, Any]]) -> dict[str, Any]:
    head_sha = pr_state.get("headRefOid") or ""

    unresolved_threads: list[dict[str, Any]] = []
    for thread in pr_state.get("reviewThreads") or []:
        if not thread.get("isResolved") and not thread.get("isOutdated"):
            first_comments = (thread.get("comments") or {}).get("nodes") or []
            first = first_comments[0] if first_comments else {}
            unresolved_threads.append(
                {
                    "id": thread.get("id") or "",
                    "path": thread.get("path") or "",
                    "line": thread.get("line"),
                    "author": ((first.get("author") or {}).get("login")) or "unknown",
                    "url": first.get("url") or "",
                }
            )

    changes_requested: list[dict[str, Any]] = []
    for rev in pr_state.get("latestOpinionatedReviews") or []:
        if rev.get("state") == "CHANGES_REQUESTED" and not is_bot_author(rev.get("author")):
            changes_requested.append(
                {
                    "id": rev.get("databaseId"),
                    "author": ((rev.get("author") or {}).get("login")) or "unknown",
                    "submittedAt": rev.get("submittedAt") or "",
                }
            )

    head_reviews = [
        rev
        for rev in (pr_state.get("reviews") or [])
        if ((rev.get("commit") or {}).get("oid") == head_sha)
        and rev.get("state") != "DISMISSED"
        and not is_module_agent_review(rev)
    ]
    head_reviews.sort(key=lambda r: (r.get("submittedAt") or "", int(r.get("databaseId") or 0)))

    blocking_head_reviews: list[dict[str, Any]] = []
    for rev in head_reviews:
        body = rev.get("body") or ""
        if (rev.get("state") == "APPROVED" and not HARD_BLOCK_RE.search(body)) or is_clearance_review(body):
            blocking_head_reviews = []
        elif is_blocking_review(body):
            match = BLOCKING_MARKER_RE.search(body)
            blocking_head_reviews.append(
                {
                    "id": rev.get("databaseId"),
                    "author": ((rev.get("author") or {}).get("login")) or "unknown",
                    "state": rev.get("state") or "",
                    "marker": match.group(0) if match else "blocking marker",
                    "submittedAt": rev.get("submittedAt") or "",
                }
            )

    failed_audit_checks = collect_failed_audit_checks(check_runs)
    blocked = bool(unresolved_threads or changes_requested or blocking_head_reviews or failed_audit_checks)
    return {
        "headRefOid": head_sha,
        "blocked": blocked,
        "unresolved_threads": unresolved_threads,
        "changes_requested": changes_requested,
        "blocking_head_reviews": blocking_head_reviews,
        "failed_audit_checks": failed_audit_checks,
    }


def dismiss_stale_bot_approvals(owner: str, name: str, pr_number: int) -> list[int]:
    raw = run_gh(["api", "--paginate", "--slurp", f"repos/{owner}/{name}/pulls/{pr_number}/reviews?per_page=100"])
    pages = json.loads(raw)
    dismissed: list[int] = []
    for page in pages:
        if not isinstance(page, list):
            continue
        for rev in page:
            login = ((rev.get("user") or {}).get("login") or "").lower()
            if login in {"github-actions[bot]", "github-actions"} and rev.get("state") == "APPROVED":
                rid = int(rev["id"])
                run_gh(
                    [
                        "api",
                        "--method",
                        "PUT",
                        f"repos/{owner}/{name}/pulls/{pr_number}/reviews/{rid}/dismissals",
                        "-f",
                        f"message={DISMISS_REASON}",
                    ]
                )
                dismissed.append(rid)
    return dismissed


def build_hold_report(static_report: str, evaluation: dict[str, Any], dismissed_ids: list[int]) -> str:
    lines: list[str] = [BOT_MARKER, HOLD_HEADING, ""]
    lines.append(
        "> **Static Module Code-Owner checks passed on this commit, but automated approval is withheld until every review concern below is resolved.**"
    )
    lines.append("")
    lines.append("### ⏸️ Blocking Review Conditions")
    lines.append("")

    threads = evaluation.get("unresolved_threads") or []
    if threads:
        lines.append(f"- **Unresolved, non-outdated review threads (`{len(threads)}`)**:")
        for t in threads[:20]:
            loc = f"`{t['path']}:{t['line']}`" if t.get("line") else f"`{t['path']}`"
            url = f" ([thread]({t['url']}))" if t.get("url") else ""
            lines.append(f"  - {loc} by `@{t['author']}`{url}")

    cr_list = evaluation.get("changes_requested") or []
    if cr_list:
        lines.append(f"- **Active `CHANGES_REQUESTED` review(s) (`{len(cr_list)}`)**:")
        for r in cr_list:
            lines.append(f"  - Review `#{r['id']}` by `@{r['author']}`")

    blocking_revs = evaluation.get("blocking_head_reviews") or []
    if blocking_revs:
        head_short = (evaluation.get("headRefOid") or "")[:12]
        lines.append(f"- **Blocking review finding(s) on current HEAD `{head_short}` (`{len(blocking_revs)}`)**:")
        for r in blocking_revs:
            lines.append(f"  - Review `#{r['id']}` (`{r['state']}`) by `@{r['author']}` — matched `{r['marker']}`")
        lines.append(
            "  - _Clear by pushing fixes or posting a newer review on the exact same HEAD commit containing `MERGE-READY`, `0 P0` + `0 P1`, or `LGTM`._"
        )

    failed_checks = evaluation.get("failed_audit_checks") or []
    if failed_checks:
        lines.append(f"- **Failed `ruthless-pr-audit` check(s) on HEAD (`{len(failed_checks)}`)**:")
        for c in failed_checks:
            url = f" ([details]({c['url']}))" if c.get("url") else ""
            lines.append(f"  - `{c['name']}`: `{c['conclusion']}`{url}")

    if dismissed_ids:
        ids_fmt = ", ".join(f"`#{rid}`" for rid in dismissed_ids)
        lines.append(f"- **Stale bot approval(s) dismissed**: {ids_fmt}")

    lines.append("")
    lines.append("---")
    lines.append("")

    # Append static module report body without duplicating marker or PASS heading.
    cleaned_static: list[str] = []
    for raw_line in static_report.splitlines():
        if raw_line.strip() == BOT_MARKER:
            continue
        if raw_line.startswith("## 🛡️ Module Code-Owner Agent Review:"):
            continue
        cleaned_static.append(raw_line)
    lines.extend(cleaned_static)
    return "\n".join(lines).strip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify PR review gate before Module Code-Owner Agent approval.")
    parser.add_argument("--repo", required=True, help="Repository in owner/name format")
    parser.add_argument("--pr-number", required=True, type=int, help="Pull request number")
    parser.add_argument("--static-report", default="", help="Path to static module_agent_review.sh Markdown report")
    parser.add_argument("--hold-report", default="", help="Output path for HOLD Markdown report when blocked")
    parser.add_argument("--json-out", default="", help="Optional output path for JSON gate evaluation")
    parser.add_argument(
        "--dismiss-stale-approvals",
        action="store_true",
        help="Dismiss active github-actions[bot] APPROVED reviews when blocked",
    )
    args = parser.parse_args(argv)

    if "/" not in args.repo:
        print(f"ERROR: invalid --repo format: {args.repo}", file=sys.stderr)
        return 1
    owner, name = args.repo.split("/", 1)

    try:
        pr_state = fetch_pr_state(owner, name, args.pr_number)
        check_runs = fetch_check_runs(owner, name, pr_state["headRefOid"])
        evaluation = evaluate_review_gate(pr_state, check_runs)

        dismissed_ids: list[int] = []
        if evaluation["blocked"] and args.dismiss_stale_approvals:
            dismissed_ids = dismiss_stale_bot_approvals(owner, name, args.pr_number)
        evaluation["dismissed_approval_ids"] = dismissed_ids

        if args.json_out:
            os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
            with open(args.json_out, "w", encoding="utf-8") as jf:
                json.dump(evaluation, jf, indent=2)

        if evaluation["blocked"]:
            static_text = ""
            if args.static_report and os.path.isfile(args.static_report):
                with open(args.static_report, "r", encoding="utf-8") as sf:
                    static_text = sf.read()
            hold_md = build_hold_report(static_text, evaluation, dismissed_ids)
            if args.hold_report:
                os.makedirs(os.path.dirname(os.path.abspath(args.hold_report)), exist_ok=True)
                with open(args.hold_report, "w", encoding="utf-8") as hf:
                    hf.write(hold_md)
            print(
                f"HOLD: PR #{args.pr_number} blocked — "
                f"unresolved_threads={len(evaluation['unresolved_threads'])}, "
                f"changes_requested={len(evaluation['changes_requested'])}, "
                f"blocking_head_reviews={len(evaluation['blocking_head_reviews'])}, "
                f"failed_audit_checks={len(evaluation['failed_audit_checks'])}"
            )
            return 2

        print(f"CLEAR: PR #{args.pr_number} has 0 unresolved threads and 0 blocking review conditions.")
        return 0
    except Exception as exc:
        print(f"ERROR: review gate evaluation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
