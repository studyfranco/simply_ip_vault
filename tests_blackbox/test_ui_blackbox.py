"""Headless Chromium CDP UI tests covering STDD REQ-013 and REQ-014 for simply_ip_vault."""

from __future__ import annotations

import json
import unittest

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, req


class UiBlackboxTests(unittest.TestCase):
    @req("REQ-013")
    def test_webui_login_rbac_tabs_and_identity_pill(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        daughter = master.json("POST", "/api/keys", {"name": "bb-ui-daughter"})
        parent = master.json("POST", "/api/keys", {"name": "bb-ui-parent", "can_manage_keys": True})
        daughter_id = daughter["id"]
        parent_id = parent["id"]

        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                has_override = page.evaluate("Boolean(document.getElementById('login-api-base'))")
                self.assertTrue(has_override)

                # Daughter login
                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-key').value = {json.dumps(daughter['plaintext_key'])};
                        document.getElementById('login-secret').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('login-api-base').value = '';
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('dashboard-container').classList.contains('hidden')")
                d_state = page.evaluate(
                    """(() => {
                        const badge = document.getElementById('current-key-tier');
                        const dot = badge ? badge.querySelector('.identity-pill-dot') : null;
                        const nameEl = badge ? badge.querySelector('.identity-pill-name') : null;
                        const hidden = (id) => {
                            const el = document.getElementById(id);
                            return !el || getComputedStyle(el).display === 'none';
                        };
                        return {
                            hasPill: !!badge && badge.classList.contains('identity-pill'),
                            hasDaughterClass: !!badge && badge.classList.contains('identity-pill-daughter'),
                            hasDot: !!dot,
                            nameText: nameEl ? nameEl.textContent : '',
                            pillText: badge ? badge.textContent : '',
                            groupsHidden: hidden('groups-tab-btn'),
                            keysHidden: hidden('keys-tab-btn'),
                            webhooksHidden: hidden('webhooks-tab-btn'),
                            settingsHidden: hidden('settings-tab-btn'),
                            auditHidden: hidden('audit-tab-btn'),
                            manageIpHidden: hidden('open-manage-ip'),
                        };
                    })()"""
                )
                self.assertTrue(d_state["hasPill"], d_state)
                self.assertTrue(d_state["hasDaughterClass"], d_state)
                self.assertTrue(d_state["hasDot"], d_state)
                self.assertEqual(d_state["nameText"], "bb-ui-daughter")
                self.assertIn("DAUGHTER", d_state["pillText"])
                self.assertTrue(d_state["groupsHidden"], d_state)
                self.assertTrue(d_state["keysHidden"], d_state)
                self.assertTrue(d_state["webhooksHidden"], d_state)
                self.assertTrue(d_state["settingsHidden"], d_state)
                self.assertTrue(d_state["auditHidden"], d_state)
                self.assertTrue(d_state["manageIpHidden"], d_state)

                # Logout and login as Parent
                page.evaluate("document.getElementById('logout-btn').click()")
                page.wait_for("!document.getElementById('login-screen').classList.contains('hidden')")
                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-key').value = {json.dumps(parent['plaintext_key'])};
                        document.getElementById('login-secret').value = {json.dumps(parent['signing_secret'])};
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for(
                    "!document.getElementById('dashboard-container').classList.contains('hidden') "
                    "&& getComputedStyle(document.getElementById('keys-tab-btn')).display !== 'none'"
                )
                p_state = page.evaluate(
                    """(() => {
                        const badge = document.getElementById('current-key-tier');
                        const nameEl = badge ? badge.querySelector('.identity-pill-name') : null;
                        const hidden = (id) => {
                            const el = document.getElementById(id);
                            return !el || getComputedStyle(el).display === 'none';
                        };
                        return {
                            hasParentClass: !!badge && badge.classList.contains('identity-pill-parent'),
                            nameText: nameEl ? nameEl.textContent : '',
                            pillText: badge ? badge.textContent : '',
                            groupsVisible: !hidden('groups-tab-btn'),
                            keysVisible: !hidden('keys-tab-btn'),
                            settingsHidden: hidden('settings-tab-btn'),
                            auditHidden: hidden('audit-tab-btn'),
                        };
                    })()"""
                )
                self.assertTrue(p_state["hasParentClass"], p_state)
                self.assertEqual(p_state["nameText"], "bb-ui-parent")
                self.assertIn("PARENT", p_state["pillText"])
                self.assertTrue(p_state["groupsVisible"], p_state)
                self.assertTrue(p_state["keysVisible"], p_state)
                self.assertTrue(p_state["settingsHidden"], p_state)
                self.assertTrue(p_state["auditHidden"], p_state)
                self.assertEqual(page.page_errors, [])
                unexpected_console = [e for e in page.console_errors if "401" not in e]
                self.assertEqual(unexpected_console, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter_id}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{parent_id}", expected_status=(200, 204))

    @req("REQ-014")
    def test_webui_breeze_surfaces_fadein_and_responsive_viewports(self) -> None:
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            css_check = page.evaluate(
                """(() => {
                    const card = document.querySelector('.login-card');
                    const cardStyle = card ? getComputedStyle(card) : null;
                    let fadeHasTransform = false;
                    for (const sheet of document.styleSheets) {
                        for (const rule of sheet.cssRules || []) {
                            if (rule.type === CSSRule.KEYFRAMES_RULE && rule.name === 'fadeIn') {
                                for (const kf of rule.cssRules) {
                                    if (kf.style.transform && kf.style.transform !== 'none') {
                                        fadeHasTransform = true;
                                    }
                                }
                            }
                        }
                    }
                    return {
                        loginBg: cardStyle ? cardStyle.backgroundColor : '',
                        loginBorder: cardStyle ? cardStyle.borderTopColor : '',
                        fadeHasTransform,
                    };
                })()"""
            )
            self.assertEqual(css_check["loginBg"], "rgb(56, 62, 69)")
            self.assertEqual(css_check["loginBorder"], "rgb(86, 91, 99)")
            self.assertFalse(css_check["fadeHasTransform"])

            page.evaluate(
                f"""(() => {{
                    document.getElementById('login-key').value = {json.dumps(daemon.master_key)};
                    document.getElementById('login-secret').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for(
                "!document.getElementById('dashboard-container').classList.contains('hidden') "
                "&& getComputedStyle(document.getElementById('audit-tab-btn')).display !== 'none'"
            )

            desktop = page.evaluate(
                """(() => {
                    document.getElementById('open-manage-ip')?.click();
                    const badge = document.getElementById('current-key-tier');
                    const modal = document.querySelector('#manage-ip-modal .modal-card');
                    const shown = (id) => {
                        const el = document.getElementById(id);
                        return !!el && getComputedStyle(el).display !== 'none';
                    };
                    const dash = document.getElementById('dashboard-container');
                    return {
                        masterPill: !!badge && badge.classList.contains('identity-pill-master'),
                        groupsVisible: shown('groups-tab-btn'),
                        keysVisible: shown('keys-tab-btn'),
                        webhooksVisible: shown('webhooks-tab-btn'),
                        executionsVisible: shown('executions-tab-btn'),
                        settingsVisible: shown('settings-tab-btn'),
                        auditVisible: shown('audit-tab-btn'),
                        modalBg: modal ? getComputedStyle(modal).backgroundColor : '',
                        modalBorder: modal ? getComputedStyle(modal).borderTopColor : '',
                        dashWidth: dash ? dash.getBoundingClientRect().width : 0,
                        scrollW: document.documentElement.scrollWidth,
                        innerW: window.innerWidth,
                    };
                })()"""
            )
            self.assertTrue(desktop["masterPill"], desktop)
            self.assertTrue(desktop["groupsVisible"], desktop)
            self.assertTrue(desktop["keysVisible"], desktop)
            self.assertTrue(desktop["webhooksVisible"], desktop)
            self.assertTrue(desktop["executionsVisible"], desktop)
            self.assertTrue(desktop["settingsVisible"], desktop)
            self.assertTrue(desktop["auditVisible"], desktop)
            self.assertEqual(desktop["modalBg"], "rgb(56, 62, 69)")
            self.assertEqual(desktop["modalBorder"], "rgb(86, 91, 99)")
            self.assertGreater(desktop["dashWidth"], 1200)
            self.assertLessEqual(desktop["scrollW"], desktop["innerW"])

            page.set_viewport(390, 844)
            mobile = page.evaluate(
                """(() => ({
                    scrollW: document.documentElement.scrollWidth,
                    innerW: window.innerWidth,
                }))()"""
            )
            self.assertLessEqual(mobile["scrollW"], mobile["innerW"])
            self.assertEqual(page.page_errors, [])
            unexpected_console = [e for e in page.console_errors if "401" not in e]
            self.assertEqual(unexpected_console, [])
