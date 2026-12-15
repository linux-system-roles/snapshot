# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Red Hat, Inc.
# SPDX-License-Identifier: MIT
# Assisted by Claude Code using model(s) rits/zai-org/glm-5-3
"""Unit tests for snapshot_lsr umount helpers."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import shutil
import tempfile
import unittest

from ansible.module_utils.snapshot_lsr.consts import SnapshotStatus
from ansible.module_utils.snapshot_lsr.utils import verify_mounted_device


class TestVerifyMountedDevice(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="snapshot-test-")
        # a fake block device and two symlinks to it, like
        # /dev/dm-0 <- /dev/mapper/vg-lv <- /dev/vg/lv
        self.device = os.path.join(self.tmp_dir, "dm-0")
        with open(self.device, "w") as f:
            f.write("")
        self.mounted_dev = os.path.join(self.tmp_dir, "mapper-vg-lv")
        os.symlink(self.device, self.mounted_dev)
        # the expected device is nested like the real /dev/vg/lv
        os.makedirs(os.path.join(self.tmp_dir, "vg"))
        self.expected_dev = os.path.join(self.tmp_dir, "vg", "lv")
        os.symlink(self.device, self.expected_dev)
        self.snapshot_dev = os.path.join(self.tmp_dir, "vg", "lv_snapset1")
        os.symlink(self.device, self.snapshot_dev)
        self.snapshot_mounted_dev = os.path.join(self.tmp_dir, "mapper-vg-lv_snapset1")
        os.symlink(self.device, self.snapshot_mounted_dev)
        self.other_device = os.path.join(self.tmp_dir, "dm-1")
        with open(self.other_device, "w") as f:
            f.write("")
        self.other_mounted_dev = os.path.join(self.tmp_dir, "mapper-vg-other")
        os.symlink(self.other_device, self.other_mounted_dev)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_matching_device(self):
        rc, _message = verify_mounted_device(
            "/mnt/mp", self.mounted_dev, "vg", ["lv"], dev_prefix=self.tmp_dir
        )
        self.assertEqual(rc, SnapshotStatus.SNAPSHOT_OK)

    def test_origin_accepted_as_alternate(self):
        # the snapshot device is requested, but the origin is mounted -
        # both are acceptable
        rc, _message = verify_mounted_device(
            "/mnt/mp",
            self.mounted_dev,
            "vg",
            ["lv_snapset1", "lv"],
            dev_prefix=self.tmp_dir,
        )
        self.assertEqual(rc, SnapshotStatus.SNAPSHOT_OK)

    def test_snapshot_accepted_as_alternate(self):
        # the origin device is requested, but the snapshot is mounted -
        # both are acceptable
        rc, _message = verify_mounted_device(
            "/mnt/mp",
            self.snapshot_mounted_dev,
            "vg",
            ["lv", "lv_snapset1"],
            dev_prefix=self.tmp_dir,
        )
        self.assertEqual(rc, SnapshotStatus.SNAPSHOT_OK)

    def test_different_device(self):
        rc, message = verify_mounted_device(
            "/mnt/mp",
            self.other_mounted_dev,
            "vg",
            ["lv_snapset1", "lv"],
            dev_prefix=self.tmp_dir,
        )
        self.assertEqual(rc, SnapshotStatus.ERROR_UMOUNT_DEVICE_MISMATCH)
        self.assertIn("does not match", message)

    def test_missing_expected_device(self):
        rc, message = verify_mounted_device(
            "/mnt/mp", self.mounted_dev, "vg", ["missing"], dev_prefix=self.tmp_dir
        )
        self.assertEqual(rc, SnapshotStatus.ERROR_UMOUNT_DEVICE_MISMATCH)
        self.assertIn("does not match", message)


if __name__ == "__main__":
    unittest.main()
