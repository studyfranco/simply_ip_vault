"""API and daemon-lifecycle STDD black-box tests for simply_ip_vault."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from run_blackbox import CTX, CanonicalClient, VaultDaemon, req


class ApiBlackboxTests(unittest.TestCase):
    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        daemon = CTX["daemon"]
        unauth = CanonicalClient(daemon.base_url, "", "")
        for path, expected_status in (
            ("/health", "ok"),
            ("/healthz", "ok"),
            ("/ready", "ready"),
            ("/readyz", "ready"),
        ):
            status, _, data = unauth.request("GET", path, signed=False)
            self.assertEqual(status, 200, path)
            payload = json.loads(data.decode("utf-8"))
            self.assertEqual(payload.get("status"), expected_status)
            self.assertNotIn("version", payload)

    @req("REQ-002")
    def test_canonical_auth_replay_bound_ips_and_strict_json(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        status, _, _ = master.request("GET", "/api/auth/me", signed=False)
        self.assertEqual(status, 401)

        stale_ts = str(int(time.time()) - 900)
        status, _, _ = master.request("GET", "/api/auth/me", timestamp=stale_ts)
        self.assertEqual(status, 401)

        hdrs = master.sign_headers("GET", "/api/auth/me", b"", timestamp=str(int(time.time()) - 10))
        bare = dict(hdrs)
        bare["X-Signature-256"] = hdrs["X-Signature-256"].removeprefix("sha256=")
        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=bare)
        self.assertEqual(status, 401)

        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)
        self.assertEqual(status, 200)
        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)
        self.assertEqual(status, 401)

        # Strict JSON deny_unknown_fields (400) and invalid UUID path (400/404 in JSON envelope)
        status, _, data = master.request(
            "POST",
            "/api/keys",
            json_body={"name": "bad", "unknown_field": True},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data.decode("utf-8")))

        status, _, data = master.request("PUT", "/api/keys/not-a-uuid", json_body={"name": "x"})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data.decode("utf-8")))

        # bound_ips evaluated after auth: bad signature returns 401 even from disallowed IP,
        # valid signature from disallowed X-Forwarded-For returns 403.
        created = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-bound", "bound_ips": "198.51.100.0/24"},
        )
        bound_client = CanonicalClient(daemon.base_url, created["plaintext_key"], created["signing_secret"])
        try:
            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                signed=False,
                extra_headers={
                    "X-API-Key": created["plaintext_key"],
                    "X-Timestamp": str(int(time.time())),
                    "X-Signature-256": "sha256=" + "00" * 32,
                    "X-Forwarded-For": "203.0.113.99",
                },
            )
            self.assertEqual(status, 401)

            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                extra_headers={"X-Forwarded-For": "203.0.113.99"},
            )
            self.assertEqual(status, 403)

            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                extra_headers={"X-Forwarded-For": "198.51.100.42"},
            )
            self.assertEqual(status, 200)
        finally:
            master.json("DELETE", f"/api/keys/{created['id']}", expected_status=(200, 204))

    @req("REQ-003", "REQ-005")
    def test_rbac_hierarchy_master_immutability_and_delegation(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        me = master.json("GET", "/api/auth/me")
        self.assertTrue(me["is_master"])
        master_id = me["id"]

        # Master immutability
        status, _, _ = master.request("POST", "/api/keys", json_body={"name": "m2", "is_master": True})
        self.assertEqual(status, 400)
        status, _, _ = master.request("DELETE", f"/api/keys/{master_id}")
        self.assertEqual(status, 403)
        status, _, _ = master.request("POST", f"/api/keys/{master_id}/rotate")
        self.assertEqual(status, 403)
        status, _, _ = master.request("POST", f"/api/keys/{master_id}/rotate-secret")
        self.assertEqual(status, 403)
        status, _, _ = master.request("PUT", f"/api/keys/{master_id}", json_body={"name": "renamed"})
        self.assertEqual(status, 403)
        master.json("PUT", f"/api/keys/{master_id}", {"bound_ips": "0.0.0.0/0,::/0"})

        parent_res = master.json("POST", "/api/keys", {"name": "bb-parent", "can_manage_keys": True})
        parent_id = parent_res["id"]
        parent = CanonicalClient(daemon.base_url, parent_res["plaintext_key"], parent_res["signing_secret"])

        daughter_res = parent.json("POST", "/api/keys", {"name": "bb-daughter"})
        daughter_id = daughter_res["id"]
        daughter = CanonicalClient(daemon.base_url, daughter_res["plaintext_key"], daughter_res["signing_secret"])

        other_res = master.json("POST", "/api/keys", {"name": "bb-other", "can_manage_keys": True})
        other_id = other_res["id"]
        other = CanonicalClient(daemon.base_url, other_res["plaintext_key"], other_res["signing_secret"])

        grp = master.json("POST", "/api/groups", {"name": "bb-rbac-grp", "group_type": "banlist"})
        grp_id = grp["id"]

        try:
            # R4 scope elevation denied for Parent
            status, _, _ = parent.request(
                "POST", "/api/keys", json_body={"name": "bad-elev", "can_create_groups": True}
            )
            self.assertEqual(status, 403)

            # Out-of-scope key edit returns 404 anti-oracle; Daughter listing returns 403
            status, _, _ = parent.request("PUT", f"/api/keys/{other_id}", json_body={"name": "hijack"})
            self.assertEqual(status, 404)
            status, _, _ = daughter.request("GET", "/api/keys")
            self.assertEqual(status, 403)

            # Master grants Parent manage + read + write (not delete) on grp, and read to other
            master.json(
                "POST",
                f"/api/keys/{parent_id}/permissions",
                {"group_id": grp_id, "can_read": True, "can_write": True, "can_delete": False, "can_manage": True},
            )
            master.json(
                "POST",
                f"/api/keys/{other_id}/permissions",
                {"group_id": grp_id, "can_read": True, "can_write": False, "can_delete": False, "can_manage": False},
            )

            # Minimal view for shared-group key belonging to another parent
            listed = parent.json("GET", "/api/keys")
            views = {k["id"]: k["view"] for k in listed}
            self.assertEqual(views[daughter_id], "full")
            self.assertEqual(views[other_id], "minimal")

            # Parent cannot delegate unheld can_delete (R1/R7)
            status, _, _ = parent.request(
                "POST",
                f"/api/keys/{daughter_id}/groups",
                json_body={"group_id": grp_id, "can_read": True, "can_write": False, "can_delete": True, "can_manage": False},
            )
            self.assertEqual(status, 403)

            # Parent delegates held can_read + can_write, then revokes via DELETE (R6)
            parent.json(
                "POST",
                f"/api/keys/{daughter_id}/permissions",
                {"group_id": grp_id, "can_read": True, "can_write": True, "can_delete": False, "can_manage": False},
            )
            parent.json("DELETE", f"/api/keys/{daughter_id}/permissions/{grp_id}", expected_status=(200, 204))
        finally:
            master.json("DELETE", f"/api/groups/{grp_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{parent_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{other_id}", expected_status=(200, 204))

    @req("REQ-004")
    def test_key_lifecycle_rotation_and_owned_entity_conflict(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        owner = master.json("POST", "/api/keys", {"name": "bb-owner", "can_create_groups": True})
        owner_id = owner["id"]
        old_k, old_s = owner["plaintext_key"], owner["signing_secret"]

        rot_k = master.json("POST", f"/api/keys/{owner_id}/rotate")
        k2, s2 = rot_k["plaintext_key"], rot_k["signing_secret"]
        status, _, _ = CanonicalClient(daemon.base_url, old_k, old_s).request("GET", "/api/auth/me")
        self.assertEqual(status, 401)

        rot_s = master.json("POST", f"/api/keys/{owner_id}/rotate-secret")
        s3 = rot_s["signing_secret"]
        status, _, _ = CanonicalClient(daemon.base_url, k2, s2).request("GET", "/api/auth/me")
        self.assertEqual(status, 401)

        owner_client = CanonicalClient(daemon.base_url, k2, s3)
        grp = owner_client.json("POST", "/api/groups", {"name": "bb-owned-grp", "group_type": "banlist"})
        grp_id = grp["id"]

        # Unresolved DELETE -> 409 Conflict with owned_entities inventory
        status, _, data = master.request("DELETE", f"/api/keys/{owner_id}")
        self.assertEqual(status, 409)
        body = json.loads(data.decode("utf-8"))
        self.assertTrue(any(e["id"] == grp_id for e in body["owned_entities"]))

        # Resolve with explicit deletion map -> 204
        master.json(
            "DELETE",
            f"/api/keys/{owner_id}",
            {"resolutions": [{"entity_type": "group", "id": grp_id, "action": "delete"}]},
            expected_status=(200, 204),
        )

    @req("REQ-006", "REQ-007")
    def test_ip_groups_records_exclusions_restore_and_purge(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        delegate = master.json("POST", "/api/keys", {"name": "bb-grp-del", "can_create_groups": True})
        del_id = delegate["id"]
        del_client = CanonicalClient(daemon.base_url, delegate["plaintext_key"], delegate["signing_secret"])

        wl = master.json("POST", "/api/groups", {"name": "bb-wl", "group_type": "whitelist"})
        bl = del_client.json(
            "POST",
            "/api/ip_groups",
            {"name": "bb-bl", "group_type": "banlist", "excluded_whitelist_ids": [wl["id"]]},
        )
        # Bare key holding no group rows gets 200 [] on /api/groups
        bare = master.json("POST", "/api/keys", {"name": "bb-bare"})
        bare_client = CanonicalClient(daemon.base_url, bare["plaintext_key"], bare["signing_secret"])
        self.assertEqual(bare_client.json("GET", "/api/groups"), [])

        # Grant can_manage without ownership: lifecycle delete must still be 403 (§3)
        master.json(
            "POST",
            f"/api/keys/{bare['id']}/permissions",
            {"group_id": bl["id"], "can_read": True, "can_write": False, "can_delete": False, "can_manage": True},
        )
        status, _, _ = bare_client.request("DELETE", f"/api/groups/{bl['id']}")
        self.assertEqual(status, 403)

        # Owner reassignment (Master-only)
        master.json("PUT", f"/api/groups/{bl['id']}/owner", {"owner_key_id": del_id})

        try:
            # Whitelist protects 93.184.216.10 against ban
            master.json("POST", "/api/white", {"target_address": "93.184.216.10", "group_id": wl["id"], "cause": "safe"})
            status, _, _ = master.request(
                "POST",
                "/api/ban",
                json_body={"target_address": "93.184.216.10", "group_id": bl["id"], "cause": "conflict"},
            )
            self.assertEqual(status, 409)

            # Non-excluded ban, query with include_total, soft delete, restore, then hard delete
            master.json("POST", "/api/ban", {"target_address": "93.184.216.11", "group_id": bl["id"], "cause": "ssh"})
            listed = master.json("GET", f"/api/ips?groups={bl['name']}&include_total=true")
            self.assertEqual(listed["total"], 1)
            self.assertEqual(listed["data"][0]["target_address"], "93.184.216.11")

            master.json(
                "DELETE",
                f"/api/ips?target_address=93.184.216.11&group_name={bl['name']}",
                expected_status=(200, 204),
            )
            deleted_view = master.json("GET", f"/api/ips?groups={bl['name']}&include_deleted=true")
            self.assertTrue(any(r["target_address"] == "93.184.216.11" and r["is_deleted"] for r in deleted_view))

            master.json("POST", "/api/ips/restore", {"target_address": "93.184.216.11", "group_name": bl["name"]})
            active_view = master.json("GET", f"/api/ips?groups={bl['name']}")
            self.assertTrue(any(r["target_address"] == "93.184.216.11" and not r["is_deleted"] for r in active_view))

            master.json(
                "DELETE",
                f"/api/ips?target_address=93.184.216.11&group_name={bl['name']}&hard=true",
                expected_status=(200, 204),
            )
            master.json("POST", "/api/system/purge-ips", {})
        finally:
            del_client.json("DELETE", f"/api/groups/{bl['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/groups/{wl['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{del_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{bare['id']}", expected_status=(200, 204))

    @req("REQ-008")
    def test_batch_records_upsert_full_replace_and_exclusions(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        wl = master.json("POST", "/api/groups", {"name": "bb-batch-wl", "group_type": "whitelist"})
        bl = master.json(
            "POST",
            "/api/groups",
            {"name": "bb-batch-bl", "group_type": "banlist", "excluded_whitelist_ids": [wl["id"]]},
        )
        try:
            master.json("POST", "/api/white", {"target_address": "93.184.216.20", "group_id": wl["id"]})

            # Duplicate canonical address refused 400
            status, _, _ = master.request(
                "POST",
                "/api/records/batch",
                json_body={
                    "group_name": bl["name"],
                    "mode": "upsert",
                    "records": [{"target_address": "93.184.216.21"}, {"target_address": "93.184.216.21/32"}],
                    "skip_webhooks": True,
                },
            )
            self.assertEqual(status, 400)

            res1 = master.json(
                "POST",
                "/api/records/batch",
                {
                    "group_name": bl["name"],
                    "mode": "upsert",
                    "records": [
                        {"target_address": "93.184.216.20", "cause": "excluded"},
                        {"target_address": "93.184.216.21", "cause": "keep"},
                        {"target_address": "93.184.216.22", "cause": "drop-me"},
                    ],
                    "skip_webhooks": True,
                },
            )
            self.assertEqual(res1["skipped_excluded"], 1)
            self.assertEqual(res1["created"], 2)

            res2 = master.json(
                "POST",
                "/api/records/batch",
                {
                    "group_name": bl["name"],
                    "mode": "full_replace",
                    "records": [{"target_address": "93.184.216.21", "cause": "still-banned"}],
                    "skip_webhooks": True,
                },
            )
            self.assertEqual(res2["soft_deleted"], 1)
        finally:
            master.json("DELETE", f"/api/groups/{bl['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/groups/{wl['id']}", expected_status=(200, 204))

    @req("REQ-009")
    def test_webhooks_auth_dispatch_clone_privacy_and_ssrf(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        receiver = CTX["receiver"]
        receiver.deliveries.clear()

        w1_key = master.json("POST", "/api/keys", {"name": "bb-wh1", "can_manage_webhooks": True})
        w2_key = master.json("POST", "/api/keys", {"name": "bb-wh2", "can_manage_webhooks": True})
        w1 = CanonicalClient(daemon.base_url, w1_key["plaintext_key"], w1_key["signing_secret"])
        w2 = CanonicalClient(daemon.base_url, w2_key["plaintext_key"], w2_key["signing_secret"])

        grp = master.json("POST", "/api/groups", {"name": "bb-wh-grp", "group_type": "banlist"})
        master.json(
            "POST",
            f"/api/keys/{w1_key['id']}/permissions",
            {"group_id": grp["id"], "can_read": True, "can_write": True, "can_delete": False, "can_manage": False},
        )
        master.json(
            "POST",
            f"/api/keys/{w2_key['id']}/permissions",
            {"group_id": grp["id"], "can_read": True, "can_write": False, "can_delete": False, "can_manage": False},
        )

        # Auth mode preconditions enforced at creation (400)
        status, _, _ = w1.request(
            "POST",
            "/api/webhooks",
            json_body={
                "name": "bad-hmac",
                "target_url": receiver.base_url + "/hook",
                "group_id": grp["id"],
                "payload_template": '{"ip":"$ip"}',
                "auth_mode": "CANONICAL_V1",
                "secret_token": "",
            },
        )
        self.assertEqual(status, 400)

        wh = w1.json(
            "POST",
            "/api/webhooks",
            {
                "name": "bb-canonical-wh",
                "target_url": receiver.base_url + "/hook",
                "group_id": grp["id"],
                "payload_template": '{"ip":"$target_address","action":"$action","group":"$group_name"}',
                "auth_mode": "CANONICAL_V1",
                "secret_token": "hook-secret",
                "api_key": "hook-api-key",
            },
        )
        wh_id = wh["id"]
        cloned_id = None
        try:
            # Creator-private: another key gets 404
            status, _, _ = w2.request("DELETE", f"/api/webhooks/{wh_id}")
            self.assertEqual(status, 404)

            # Live test webhook dispatch + execution log
            w1.json("POST", f"/api/webhooks/{wh_id}/test", {})
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not receiver.deliveries:
                time.sleep(0.05)
            self.assertGreaterEqual(len(receiver.deliveries), 1)
            self.assertTrue(receiver.deliveries[0]["headers"].get("x-signature-256", "").startswith("sha256="))

            execs = w1.json("GET", f"/api/webhooks/executions?webhook_id={wh_id}")
            self.assertGreaterEqual(len(execs), 1)

            cloned = master.json(
                "POST",
                f"/api/webhooks/{wh_id}/clone",
                {"name": "bb-canonical-wh-clone"},
                expected_status=(200, 201),
            )
            cloned_id = cloned["id"]
            self.assertNotEqual(cloned_id, wh_id)
            self.assertNotEqual(cloned.get("secret_token"), "hook-secret")

            # SSRF check on a separate daemon with ALLOW_PRIVATE_WEBHOOKS=false
            ssrf_daemon = VaultDaemon(CTX["binary"], allow_private_webhooks=False)
            ssrf_daemon.start()
            try:
                ssrf_master = ssrf_daemon.client()
                sgrp = ssrf_master.json("POST", "/api/groups", {"name": "ssrf-grp", "group_type": "banlist"})
                ssrf_wh = ssrf_master.json(
                    "POST",
                    "/api/webhooks",
                    {
                        "name": "ssrf-hook",
                        "target_url": receiver.base_url + "/blocked",
                        "group_id": sgrp["id"],
                        "payload_template": '{"ip":"$ip"}',
                        "auth_mode": "NONE",
                    },
                )
                receiver.deliveries.clear()
                ssrf_res = ssrf_master.json("POST", f"/api/webhooks/{ssrf_wh['id']}/test", {})
                self.assertFalse(ssrf_res["success"])
                self.assertTrue(ssrf_res.get("error"))
                self.assertEqual(len(receiver.deliveries), 0)
            finally:
                ssrf_daemon.stop()
        finally:
            if cloned_id:
                master.json("DELETE", f"/api/webhooks/{cloned_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/webhooks/{wh_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/groups/{grp['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{w1_key['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{w2_key['id']}", expected_status=(200, 204))

    @req("REQ-010", "REQ-011", "REQ-012")
    def test_analytics_intersection_settings_and_audit_logs(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        g1 = master.json("POST", "/api/groups", {"name": "bb-stat-1", "group_type": "banlist"})
        g2 = master.json("POST", "/api/groups", {"name": "bb-stat-2", "group_type": "banlist"})
        d_key = master.json("POST", "/api/keys", {"name": "bb-stat-daughter", "can_create_groups": True})
        d_client = CanonicalClient(daemon.base_url, d_key["plaintext_key"], d_key["signing_secret"])

        try:
            # Daughter creates and bans inside owned group g_owned (to leave denormalized audit row),
            # plus holds read access on g1 only (not g2).
            owned_grp = d_client.json("POST", "/api/groups", {"name": "bb-stat-owned", "group_type": "banlist"})
            d_client.json("POST", "/api/ban", {"target_address": "93.184.216.30", "group_id": owned_grp["id"], "cause": "audit-check"})
            master.json("DELETE", f"/api/groups/{owned_grp['id']}", expected_status=(200, 204))

            master.json(
                "POST",
                f"/api/keys/{d_key['id']}/permissions",
                {"group_id": g1["id"], "can_read": True, "can_write": False, "can_delete": False, "can_manage": False},
            )
            master.json("POST", "/api/ban", {"target_address": "93.184.216.31", "group_id": g1["id"], "cause": "multi"})
            master.json("POST", "/api/ban", {"target_address": "93.184.216.31", "group_id": g2["id"], "cause": "multi"})

            m_analytics = master.json("GET", "/api/stats/analytics")
            d_analytics = d_client.json("GET", "/api/stats/analytics")
            m_names = {g["group_name"] for g in m_analytics["groups"]}
            d_names = {g["group_name"] for g in d_analytics["groups"]}
            self.assertIn(g2["name"], m_names)
            self.assertNotIn(g2["name"], d_names)

            inter = master.json("GET", f"/api/stats/intersection?groups={g1['name']},{g2['name']}")
            self.assertTrue(any(r["target_address"] == "93.184.216.31" for r in inter["items"]))

            # Non-master gets 403 on settings and audit-logs
            status, _, _ = d_client.request("GET", "/api/settings")
            self.assertEqual(status, 403)
            status, _, _ = d_client.request("GET", "/api/audit-logs")
            self.assertEqual(status, 403)

            settings = master.json("GET", "/api/settings")
            self.assertTrue(settings["encryption_enabled"])
            updated = master.json("PUT", "/api/settings", {"normalize_ipv6_to_48": not settings["normalize_ipv6_to_48"]})
            self.assertEqual(updated["normalize_ipv6_to_48"], not settings["normalize_ipv6_to_48"])
            master.json("PUT", "/api/settings", {"normalize_ipv6_to_48": settings["normalize_ipv6_to_48"]})
        finally:
            master.json("DELETE", f"/api/keys/{d_key['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/groups/{g1['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/groups/{g2['id']}", expected_status=(200, 204))

        # Audit log still preserves denormalized api_key_name after acting key was deleted
        audits = master.json("GET", "/api/audit-logs?action=GROUP_CREATE&limit=100")
        self.assertTrue(any(a["api_key_name"] == "bb-stat-daughter" for a in audits))

    @req("REQ-015")
    def test_encryption_key_canary_rejects_mismatched_key(self) -> None:
        with tempfile.TemporaryDirectory(prefix="siv-canary-") as tmpdir:
            db_path = Path(tmpdir) / "canary.db"
            d1 = VaultDaemon(CTX["binary"], encryption_key="c3" * 32, db_path=db_path)
            d1.start()
            d1.stop(keep_tmpdir=True)

            d2 = VaultDaemon(CTX["binary"], encryption_key="d4" * 32, db_path=db_path)
            code, output = d2.run_expect_failure()
            self.assertNotEqual(code, 0)
            self.assertIn("vault_encryption_key", output.lower())
            self.assertIn("decryption", output.lower())
