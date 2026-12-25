#!/usr/bin/env python3
"""Fetch complete GitHub Actions CI status, skips, annotations, and failure logs for Forgejo CI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


API_VERSION = "2022-11-28"
USER_AGENT = "forgejo-github-ci-feedback/1.0"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
ERROR_LINE_RE = re.compile(r"(##\[error\]|\berror\b[:\s]|\bfatal\b[:\s]|\bfailed\b)", re.IGNORECASE)
FAILING_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale"}
)
MAX_LOG_BYTES = 10 * 1024 * 1024
MAX_JSON_BYTES = 10 * 1024 * 1024
MAX_PAGES = 10
MAX_ERROR_LINES = 40
HTTP_TIMEOUT_SECONDS = 30
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
REDACTED = "***REDACTED***"


class FeedbackError(RuntimeError):
    """Raised for configuration, API, or timeout errors (exit code 2)."""


def origin_of(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
    return (scheme, host, port)


def redact_text(text: str, secret: str) -> str:
    if not secret:
        return text
    return text.replace(secret, REDACTED)


def redact_obj(value: Any, secret: str) -> Any:
    if isinstance(value, str):
        return redact_text(value, secret)
    if isinstance(value, list):
        return [redact_obj(item, secret) for item in value]
    if isinstance(value, dict):
        return {k: redact_obj(v, secret) for k, v in value.items()}
    return value


def sanitize_filename(name: str, max_len: int = 64) -> str:
    cleaned = SAFE_NAME_RE.sub("_", name).strip("._-")
    return (cleaned or "job")[:max_len]


def is_valid_repo(repo: str | None) -> bool:
    if not repo or not REPO_RE.fullmatch(repo):
        return False
    owner, name = repo.split("/", 1)
    return owner not in {".", ".."} and name not in {".", ".."}


def validate_api_base(api_base: str) -> None:
    parsed = urllib.parse.urlsplit(api_base)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise FeedbackError(f"Invalid --api-base URL (missing host): {api_base!r}")
        return
    if scheme == "http" and host in LOOPBACK_HOSTS:
        return
    raise FeedbackError(
        f"Unsupported --api-base URL (https required for non-loopback hosts): {api_base!r}"
    )


def is_failing(conclusion: str | None) -> bool:
    return (conclusion or "").lower() in FAILING_CONCLUSIONS


class _SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip sensitive auth headers whenever a redirect crosses origins."""

    def __init__(self, allowed_origin: tuple[str, str, int | None]) -> None:
        super().__init__()
        self.allowed_origin = allowed_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_parsed = urllib.parse.urlsplit(newurl)
        if new_parsed.scheme.lower() not in {"http", "https"}:
            raise FeedbackError(f"Refusing redirect to unsupported scheme: {new_parsed.scheme!r}")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if origin_of(new_req.full_url) != self.allowed_origin:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_dict.keys()):
                    if key.lower() in SENSITIVE_HEADERS:
                        del hdr_dict[key]
        return new_req


@dataclass(frozen=True)
class GitHubClient:
    api_base: str
    token: str
    timeout: int = HTTP_TIMEOUT_SECONDS

    def _opener(self) -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(_SameOriginAuthRedirectHandler(origin_of(self.api_base)))

    def _request(
        self, url: str, accept: str, max_bytes: int, allow_truncate: bool = False
    ) -> bytes:
        headers = {
            "Accept": accept,
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self._opener().open(req, timeout=self.timeout) as resp:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    if allow_truncate:
                        return data[:max_bytes] + b"\n... [truncated at 10 MiB limit]\n"
                    raise FeedbackError(f"Response from {url} exceeded {max_bytes} byte limit")
                return data
        except urllib.error.HTTPError as exc:
            body = exc.read(2048).decode("utf-8", errors="replace")
            raise FeedbackError(
                redact_text(f"GitHub API HTTP {exc.code} for {url}: {body.strip()}", self.token)
            ) from exc
        except urllib.error.URLError as exc:
            raise FeedbackError(
                redact_text(f"GitHub API request failed for {url}: {exc.reason}", self.token)
            ) from exc

    def get_json(self, path: str) -> Any:
        url = f"{self.api_base.rstrip('/')}/{path.lstrip('/')}"
        raw = self._request(
            url, accept="application/vnd.github+json", max_bytes=MAX_JSON_BYTES, allow_truncate=False
        )
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FeedbackError(f"Invalid JSON from GitHub API {url}: {exc}") from exc

    def get_job_logs(self, repo: str, job_id: int) -> str:
        url = f"{self.api_base.rstrip('/')}/repos/{repo}/actions/jobs/{job_id}/logs"
        raw = self._request(
            url, accept="application/vnd.github+json", max_bytes=MAX_LOG_BYTES, allow_truncate=True
        )
        return redact_text(raw.decode("utf-8", errors="replace"), self.token)


def fetch_runs_for_sha(client: GitHubClient, repo: str, sha: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"head_sha": sha, "per_page": 100})
    payload = client.get_json(f"/repos/{repo}/actions/runs?{query}")
    runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
    if not isinstance(runs, list):
        raise FeedbackError("Unexpected response from actions/runs: missing workflow_runs list")
    return runs


def fetch_jobs_for_run(client: GitHubClient, repo: str, run_id: int) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        suffix = "?per_page=100" if page == 1 else f"?per_page=100&page={page}"
        payload = client.get_json(f"/repos/{repo}/actions/runs/{run_id}/jobs{suffix}")
        batch = payload.get("jobs") if isinstance(payload, dict) else None
        if not isinstance(batch, list):
            raise FeedbackError(f"Unexpected response from actions/runs/{run_id}/jobs")
        jobs.extend(batch)
        total = payload.get("total_count", len(jobs))
        if len(batch) < 100 or len(jobs) >= total:
            break
    return jobs


def fetch_annotations(client: GitHubClient, repo: str, job_id: int) -> tuple[list[dict[str, Any]], str | None]:
    annotations: list[dict[str, Any]] = []
    try:
        for page in range(1, MAX_PAGES + 1):
            suffix = "?per_page=100" if page == 1 else f"?per_page=100&page={page}"
            batch = client.get_json(f"/repos/{repo}/check-runs/{job_id}/annotations{suffix}")
            if not isinstance(batch, list):
                return annotations, "Unexpected annotations payload format"
            annotations.extend(batch)
            if len(batch) < 100:
                break
        return annotations, None
    except FeedbackError as exc:
        return [], str(exc)


def extract_error_lines(log_text: str) -> list[str]:
    matches = [line for line in log_text.splitlines() if ERROR_LINE_RE.search(line)]
    return matches[-MAX_ERROR_LINES:]


def write_report(output_dir: Path, report: dict[str, Any], secret: str) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "github-ci-report.json"
    safe_report = redact_obj(report, secret)
    report_path.write_text(json.dumps(safe_report, indent=2) + "\n", encoding="utf-8")
    return report_path


def wait_for_runs(
    client: GitHubClient,
    repo: str,
    sha: str,
    mirror_timeout: float,
    run_timeout: float,
    poll_interval: float,
    min_runs: int = 1,
) -> list[dict[str, Any]]:
    start = time.monotonic()
    mirror_deadline = start + mirror_timeout
    runs: list[dict[str, Any]] = []

    print(
        f"Polling GitHub Actions for {repo}@{sha} "
        f"(min_runs={min_runs}, mirror timeout: {mirror_timeout}s)...",
        flush=True,
    )
    while True:
        runs = fetch_runs_for_sha(client, repo, sha)
        if len(runs) >= min_runs:
            break
        remaining = mirror_deadline - time.monotonic()
        if remaining <= 0:
            if runs:
                print(
                    f"Proceeding with {len(runs)}/{min_runs} discovered workflow run(s) after mirror timeout.",
                    flush=True,
                )
                break
            raise FeedbackError(
                f"No GitHub Actions workflow runs found for {repo}@{sha} within {mirror_timeout}s."
            )
        if runs:
            print(f"Found {len(runs)}/{min_runs} expected workflow run(s); waiting...", flush=True)
        time.sleep(min(poll_interval, remaining))

    run_deadline = time.monotonic() + run_timeout
    while True:
        incomplete = [r for r in runs if r.get("status") != "completed"]
        if not incomplete:
            return runs
        summary = ", ".join(
            f"{r.get('name', 'workflow')}#{r.get('id')}={r.get('status')}" for r in incomplete
        )
        remaining = run_deadline - time.monotonic()
        if remaining <= 0:
            raise FeedbackError(
                f"Timed out after {run_timeout}s waiting for GitHub Actions runs to complete: {summary}"
            )
        print(f"Waiting for completion: {summary}", flush=True)
        time.sleep(min(poll_interval, remaining))
        runs = fetch_runs_for_sha(client, repo, sha)


def build_report(
    client: GitHubClient,
    repo: str,
    sha: str,
    runs: list[dict[str, Any]],
    output_dir: Path,
    log_tail_lines: int,
) -> dict[str, Any]:
    logs_dir = output_dir / "logs"
    report_runs: list[dict[str, Any]] = []
    summary = {
        "total_runs": 0,
        "failed_runs": 0,
        "skipped_runs": 0,
        "total_jobs": 0,
        "failed_jobs": 0,
        "skipped_jobs": 0,
        "failed_steps": 0,
        "skipped_steps": 0,
    }
    has_failure = False

    for run in runs:
        run_id = int(run["id"])
        run_conclusion = run.get("conclusion")
        summary["total_runs"] += 1
        if is_failing(run_conclusion):
            summary["failed_runs"] += 1
            has_failure = True
        elif (run_conclusion or "").lower() == "skipped":
            summary["skipped_runs"] += 1

        raw_jobs = fetch_jobs_for_run(client, repo, run_id)
        report_jobs: list[dict[str, Any]] = []

        for job in raw_jobs:
            job_id = int(job["id"])
            job_name = str(job.get("name") or f"job-{job_id}")
            job_conclusion = job.get("conclusion")
            steps = job.get("steps") or []
            skipped_steps = [str(s.get("name")) for s in steps if (s.get("conclusion") or "").lower() == "skipped"]
            failed_steps = [str(s.get("name")) for s in steps if is_failing(s.get("conclusion"))]

            summary["total_jobs"] += 1
            summary["skipped_steps"] += len(skipped_steps)
            summary["failed_steps"] += len(failed_steps)

            job_entry: dict[str, Any] = {
                "id": job_id,
                "name": job_name,
                "status": job.get("status"),
                "conclusion": job_conclusion,
                "html_url": job.get("html_url"),
                "skipped_steps": skipped_steps,
                "failed_steps": failed_steps,
                "steps": [
                    {
                        "name": s.get("name"),
                        "status": s.get("status"),
                        "conclusion": s.get("conclusion"),
                    }
                    for s in steps
                ],
                "annotations": [],
                "annotations_error": None,
                "log_file": None,
                "log_error": None,
                "log_tail": [],
                "error_lines": [],
            }

            if (job_conclusion or "").lower() == "skipped":
                summary["skipped_jobs"] += 1

            if is_failing(job_conclusion):
                summary["failed_jobs"] += 1
                has_failure = True
                annotations, ann_err = fetch_annotations(client, repo, job_id)
                job_entry["annotations"] = redact_obj(annotations, client.token)
                job_entry["annotations_error"] = redact_text(ann_err, client.token) if ann_err else None
                try:
                    log_text = client.get_job_logs(repo, job_id)
                    logs_dir.mkdir(parents=True, exist_ok=True)
                    log_filename = f"{run_id}-{job_id}-{sanitize_filename(job_name)}.log"
                    log_path = logs_dir / log_filename
                    log_path.write_text(log_text, encoding="utf-8")
                    job_entry["log_file"] = str(log_path.relative_to(output_dir))
                    lines = log_text.splitlines()
                    job_entry["log_tail"] = lines[-log_tail_lines:] if log_tail_lines > 0 else []
                    job_entry["error_lines"] = extract_error_lines(log_text)
                except FeedbackError as exc:
                    job_entry["log_error"] = redact_text(str(exc), client.token)

            report_jobs.append(job_entry)

        report_runs.append(
            {
                "id": run_id,
                "name": run.get("name"),
                "workflow_id": run.get("workflow_id"),
                "event": run.get("event"),
                "head_branch": run.get("head_branch"),
                "run_attempt": run.get("run_attempt"),
                "status": run.get("status"),
                "conclusion": run_conclusion,
                "html_url": run.get("html_url"),
                "jobs": report_jobs,
            }
        )

    return redact_obj(
        {
            "repo": repo,
            "sha": sha,
            "status": "failure" if has_failure else "success",
            "summary": summary,
            "runs": report_runs,
        },
        client.token,
    )


def print_report(report: dict[str, Any], secret: str) -> None:
    s = report["summary"]
    lines: list[str] = [
        f"=== GitHub Actions CI Report: {report['repo']}@{report['sha']} ===",
        f"Overall status: {report['status'].upper()}",
        (
            f"Summary: runs={s['total_runs']} (failed={s['failed_runs']}, skipped={s['skipped_runs']}), "
            f"jobs={s['total_jobs']} (failed={s['failed_jobs']}, skipped={s['skipped_jobs']}), "
            f"steps (failed={s['failed_steps']}, skipped={s['skipped_steps']})"
        ),
    ]

    for run in report["runs"]:
        lines.append("")
        lines.append(
            f"Run #{run['id']} [{run.get('conclusion') or run.get('status')}] "
            f"{run.get('name')} (event={run.get('event')}, attempt={run.get('run_attempt')}) "
            f"{run.get('html_url') or ''}"
        )
        for job in run["jobs"]:
            conclusion = job.get("conclusion") or job.get("status")
            lines.append(f"  - Job [{conclusion}] {job['name']} ({job.get('html_url') or ''})")
            if job["skipped_steps"]:
                lines.append(f"    skipped steps: {', '.join(job['skipped_steps'])}")
            if job["failed_steps"]:
                lines.append(f"    failed steps: {', '.join(job['failed_steps'])}")
            if job["annotations"]:
                lines.append("    annotations:")
                for ann in job["annotations"]:
                    level = ann.get("annotation_level", "notice")
                    path = ann.get("path") or ""
                    line_no = ann.get("start_line")
                    loc = f"{path}:{line_no}" if path and line_no else path
                    msg = ann.get("message") or ""
                    lines.append(f"      [{level}] {loc} {msg}".rstrip())
            if job["annotations_error"]:
                lines.append(f"    annotations unavailable: {job['annotations_error']}")
            if job["log_file"]:
                lines.append(f"    saved log: {job['log_file']}")
            if job["log_error"]:
                lines.append(f"    log unavailable: {job['log_error']}")
            if job["error_lines"]:
                lines.append("    error lines:")
                for err_line in job["error_lines"]:
                    lines.append(f"      {err_line}")
            if job["log_tail"]:
                lines.append(f"    log tail (last {len(job['log_tail'])} lines):")
                for tail_line in job["log_tail"]:
                    lines.append(f"      {tail_line}")

    print(redact_text("\n".join(lines), secret))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPO"), help="GitHub owner/repo")
    parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA"), help="Commit SHA to inspect")
    parser.add_argument(
        "--api-base",
        default=os.environ.get("GITHUB_CI_API_URL", "https://api.github.com"),
        help="GitHub REST API base URL (must be https for non-loopback hosts)",
    )
    parser.add_argument(
        "--output-dir",
        default="forgejo-ci-report",
        help="Directory for github-ci-report.json and failure logs",
    )
    parser.add_argument("--mirror-timeout", type=float, default=300.0)
    parser.add_argument("--run-timeout", type=float, default=3600.0)
    parser.add_argument("--poll-interval", type=float, default=15.0)
    parser.add_argument("--log-tail-lines", type=int, default=120)
    parser.add_argument("--min-runs", type=int, default=1)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    token = os.environ.get("GITHUB_CI_TOKEN", "").strip()
    output_dir = Path(args.output_dir)

    try:
        if not token:
            raise FeedbackError("Missing required environment variable: GITHUB_CI_TOKEN")
        if not is_valid_repo(args.repo):
            raise FeedbackError(f"Invalid or missing --repo / GITHUB_REPO: {args.repo!r}")
        if not args.sha or not SHA_RE.fullmatch(args.sha):
            raise FeedbackError(f"Invalid or missing --sha / GITHUB_SHA: {args.sha!r}")
        validate_api_base(args.api_base)
        if args.poll_interval <= 0 or args.mirror_timeout < 0 or args.run_timeout < 0:
            raise FeedbackError("Timeout and poll interval arguments must be non-negative (poll > 0).")
        if args.min_runs < 1:
            raise FeedbackError("--min-runs must be at least 1.")

        client = GitHubClient(api_base=args.api_base, token=token)
        runs = wait_for_runs(
            client=client,
            repo=args.repo,
            sha=args.sha,
            mirror_timeout=args.mirror_timeout,
            run_timeout=args.run_timeout,
            poll_interval=args.poll_interval,
            min_runs=args.min_runs,
        )
        report = build_report(
            client=client,
            repo=args.repo,
            sha=args.sha,
            runs=runs,
            output_dir=output_dir,
            log_tail_lines=args.log_tail_lines,
        )
        report_path = write_report(output_dir, report, token)
        print_report(report, token)
        print(f"\nReport written to {report_path}")
        return 1 if report["status"] == "failure" else 0
    except FeedbackError as exc:
        message = redact_text(str(exc), token)
        error_report = {
            "repo": args.repo,
            "sha": args.sha,
            "status": "error",
            "error": message,
            "summary": {
                "total_runs": 0,
                "failed_runs": 0,
                "skipped_runs": 0,
                "total_jobs": 0,
                "failed_jobs": 0,
                "skipped_jobs": 0,
                "failed_steps": 0,
                "skipped_steps": 0,
            },
            "runs": [],
        }
        try:
            write_report(output_dir, error_report, token)
        except OSError:
            pass
        print(f"ERROR: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
