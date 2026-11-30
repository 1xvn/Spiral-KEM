import unittest
from unittest.mock import patch

import experiment


class HostEnvironmentChecks(unittest.TestCase):
    def test_windows_without_linux_metadata(self):
        with (
            patch.object(experiment.platform, "system", return_value="Windows"),
            patch.object(experiment.platform, "platform", return_value="Windows-11"),
            patch.object(experiment.platform, "processor", return_value=""),
            patch.object(experiment.platform, "machine", return_value="AMD64"),
            patch.object(experiment.platform, "freedesktop_os_release",
                         side_effect=AssertionError("called Linux OS discovery")),
            patch.object(experiment.os, "sched_getaffinity", None, create=True),
        ):
            host = experiment.host_environment()
        self.assertEqual(host["os"], "Windows-11")
        self.assertEqual(host["architecture"], "AMD64")
        self.assertEqual(host["cpu"], "AMD64")
        self.assertIsNone(host["cpu_affinity"])
