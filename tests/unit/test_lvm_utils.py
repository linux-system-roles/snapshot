# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Red Hat, Inc.
# SPDX-License-Identifier: MIT
# Assisted by Claude Code using model(s) rits/zai-org/glm-5-3
"""Unit tests for snapshot_lsr sizing helpers."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import unittest

from ansible.module_utils.snapshot_lsr import lvm as lvm_mod
from ansible.module_utils.snapshot_lsr.consts import SnapshotStatus
from ansible.module_utils.snapshot_lsr.lvm import (
    get_snapshot_size_required,
    LVM_MIN_SNAPSHOT_SIZE,
)
from ansible.module_utils.snapshot_lsr.lvm_utils import round_up

MiB = 1024 * 1024
EXTENT_4M = 4 * MiB
EXTENT_6M = 6 * MiB


class TestRoundUp(unittest.TestCase):
    def test_exact_multiple_is_unchanged(self):
        # a value that is already an exact multiple must not be bumped up
        # by another multiple
        self.assertEqual(round_up(3 * EXTENT_4M, EXTENT_4M), 3 * EXTENT_4M)
        self.assertEqual(round_up(2 * EXTENT_6M, EXTENT_6M), 2 * EXTENT_6M)

    def test_rounds_up_to_next_multiple(self):
        self.assertEqual(round_up(1, EXTENT_4M), EXTENT_4M)
        self.assertEqual(round_up(3 * EXTENT_4M - 1, EXTENT_4M), 3 * EXTENT_4M)

    def test_zero_stays_zero(self):
        self.assertEqual(round_up(0, EXTENT_4M), 0)


class TestGetSnapshotSizeRequired(unittest.TestCase):
    def test_percent_size_is_extent_aligned(self):
        # 40% of a 300MiB lv is 120MiB - an exact 30 extents
        self.assertEqual(
            get_snapshot_size_required(300 * MiB, "40", EXTENT_4M), 30 * EXTENT_4M
        )

    def test_percent_size_rounds_up_to_extent(self):
        # 33% of a 300MiB lv is 99MiB - rounds up to 25 extents (100MiB)
        self.assertEqual(
            get_snapshot_size_required(300 * MiB, "33", EXTENT_4M), 25 * EXTENT_4M
        )

    def test_minimum_size_is_extent_aligned(self):
        # a small lv falls back to the minimum snapshot size, which must
        # itself be rounded up to a whole physical extent
        self.assertEqual(
            get_snapshot_size_required(1 * MiB, "15", EXTENT_4M),
            LVM_MIN_SNAPSHOT_SIZE,
        )
        # 64MiB is not a multiple of a 6MiB extent - round up to 66MiB
        self.assertEqual(
            get_snapshot_size_required(1 * MiB, "15", EXTENT_6M), 11 * EXTENT_6M
        )


class TestExtendSizeSatisfied(unittest.TestCase):
    def setUp(self):
        lv_space = lvm_mod.LVSpaceState()
        lv_space.lv_size = 100 * MiB
        vg_space = lvm_mod.VGSpaceState()
        vg_space.lvs = {"snap": lv_space}
        self.space_dict = {"vg": vg_space}
        self._orig_get_current_space_state = lvm_mod.get_current_space_state
        lvm_mod.get_current_space_state = lambda module: (
            SnapshotStatus.SNAPSHOT_OK,
            "",
            self.space_dict,
        )

    def tearDown(self):
        lvm_mod.get_current_space_state = self._orig_get_current_space_state

    def test_size_satisfied(self):
        self.assertTrue(lvm_mod.extend_size_satisfied(None, "vg", "snap", 100 * MiB))
        self.assertTrue(lvm_mod.extend_size_satisfied(None, "vg", "snap", 50 * MiB))

    def test_size_not_satisfied(self):
        self.assertFalse(
            lvm_mod.extend_size_satisfied(None, "vg", "snap", 100 * MiB + 1)
        )

    def test_vg_or_lv_missing(self):
        self.assertFalse(lvm_mod.extend_size_satisfied(None, "novg", "snap", 1))
        self.assertFalse(lvm_mod.extend_size_satisfied(None, "vg", "nolv", 1))

    def test_get_space_state_failure(self):
        lvm_mod.get_current_space_state = lambda module: (
            SnapshotStatus.ERROR_LVS_FAILED,
            "",
            None,
        )
        self.assertFalse(lvm_mod.extend_size_satisfied(None, "vg", "snap", 1))


if __name__ == "__main__":
    unittest.main()
