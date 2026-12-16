"""Offline controls for the two pinned evidence summaries."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

import check


class ReplayChecks(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((check.HERE / 'sites.json').read_bytes())

    def read(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return check.replay(self.data)

    def test_all_selected_contexts(self):
        self.assertEqual(len(self.read()), 9)

    def test_missing_round(self):
        del self.data['frames']['run-3']
        with self.assertRaisesRegex(ValueError, 'coverage'):
            self.read()

    def test_different_log(self):
        self.data['logs']['success'] = self.data['logs']['run-1']
        with self.assertRaisesRegex(ValueError, 'log association'):
            self.read()

    def test_wrong_use(self):
        self.data['frames']['run-2'][0] += 1
        with self.assertRaisesRegex(ValueError, 'use'):
            self.read()

    def test_wrong_origin(self):
        self.data['frames']['tls-only-default'][2] -= 1
        with self.assertRaisesRegex(ValueError, 'stack origin'):
            self.read()

    def test_other_read_sites(self):
        for label, binary in [('success', 'spiral-lab'), ('tls-only-aes256', 'tls_control')]:
            with self.subTest(label=label):
                first, other = self.data['images'][binary]['read_calls']
                with patch.dict(self.data['images'][binary], read_calls=[other, first]):
                    with self.assertRaisesRegex(ValueError, 'read caller'):
                        self.read()

    def test_changed_strict_result(self):
        with patch.dict(check.VERSIONS['runs'][0], strict='passed'):
            with self.assertRaisesRegex(ValueError, 'round'):
                self.read()
