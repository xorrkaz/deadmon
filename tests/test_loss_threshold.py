# SPDX-License-Identifier: MIT
# Copyright (c) 2018 Interop Tokyo ShowNet NOC team
# Copyright (c) 2026 Joe Clarke <jclarke@marcuscom.com>
# Based on the original deadman work by upa@haeena.net.

from pathlib import Path
from unittest import TestCase

from deadmon.app import (
    PING_FAILED,
    PING_SUCCESS,
    ConfigError,
    ProbeResult,
    effective_alert_config,
    new_target_state,
    normalize_config,
    public_config,
)


def test_config(alerts=None, group_alerts=None):
    return normalize_config(
        {
            "alerts": alerts or {},
            "groups": [
                {
                    "name": "WAN",
                    "alerts": group_alerts,
                    "targets": [{"name": "router", "address": "192.0.2.1"}],
                }
            ],
        },
        Path("test.yaml"),
    )


class LossThresholdConfigTests(TestCase):
    def test_default_and_group_override_are_exposed(self):
        config = test_config(group_alerts={"loss_threshold_percent": 12.5})
        alert_config = effective_alert_config(config.targets[0], config)

        self.assertEqual(config.alerts.loss_threshold_percent, 20.0)
        self.assertEqual(alert_config.loss_threshold_percent, 12.5)
        self.assertEqual(public_config(config)["alerts"]["loss_threshold_percent"], 20.0)
        self.assertEqual(
            public_config(config)["groups"][0]["alerts"]["loss_threshold_percent"],
            12.5,
        )

    def test_loss_threshold_must_be_between_zero_and_one_hundred(self):
        for value in (-1, 100.1, "NaN"):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                test_config(alerts={"loss_threshold_percent": value})


class LossThresholdStateTests(TestCase):
    def test_nonconsecutive_loss_triggers_at_twenty_percent_of_full_window(self):
        config = test_config()
        state = new_target_state(config.targets[0], config)
        transition = None

        for index in range(30):
            failed = index in {4, 9, 14, 19, 24, 29}
            transition = state.consume(
                ProbeResult(success=not failed, code=PING_FAILED if failed else PING_SUCCESS),
                alert_threshold=3,
                clear_threshold=2,
                rtt_scale_ms=10,
                loss_threshold_percent=20,
            )
            if index < 29:
                self.assertIsNone(transition)

        self.assertIsNotNone(transition)
        self.assertEqual(transition.action, "active")
        self.assertEqual(transition.window_loss_rate, 20.0)
        self.assertTrue(state.alert_active)

        state.consume(
            ProbeResult(success=True, code=PING_SUCCESS),
            alert_threshold=3,
            clear_threshold=2,
            rtt_scale_ms=10,
            loss_threshold_percent=20,
        )
        cleared = state.consume(
            ProbeResult(success=True, code=PING_SUCCESS),
            alert_threshold=3,
            clear_threshold=2,
            rtt_scale_ms=10,
            loss_threshold_percent=20,
        )
        self.assertIsNotNone(cleared)
        self.assertEqual(cleared.action, "cleared")

        reactivated = state.consume(
            ProbeResult(success=False, code=PING_FAILED),
            alert_threshold=3,
            clear_threshold=2,
            rtt_scale_ms=10,
            loss_threshold_percent=20,
        )
        self.assertIsNotNone(reactivated)
        self.assertEqual(reactivated.action, "active")
        self.assertEqual(reactivated.consecutive_down, 1)

    def test_loss_below_percentage_does_not_trigger(self):
        config = test_config()
        state = new_target_state(config.targets[0], config)
        transition = None

        for index in range(30):
            failed = index in {4, 9, 14, 19, 24}
            transition = state.consume(
                ProbeResult(success=not failed, code=PING_FAILED if failed else PING_SUCCESS),
                alert_threshold=3,
                clear_threshold=2,
                rtt_scale_ms=10,
                loss_threshold_percent=20,
            )

        self.assertIsNone(transition)
        self.assertFalse(state.alert_active)
