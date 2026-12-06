"""Regression checks for the integration lab's result validation."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import lab


class InspectorTests(unittest.TestCase):
    tools = {"tools": [{"name": "switch_diagnose_port"}]}
    devices = {"content": [{"type": "text", "text": "lab-switch: switch, family dlink-dgs1210"}]}

    def inspect(self, listing, call):
        outputs = [subprocess.CompletedProcess([], 0, stdout=json.dumps(value))
                   for value in (listing, call)]
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(lab, "executable", return_value="mcp-inspector"), \
                mock.patch.object(lab.subprocess, "run", side_effect=outputs), \
                contextlib.redirect_stdout(io.StringIO()):
            lab.inspector(Path(directory))

    def test_accepts_inspector_results(self):
        self.inspect({"result": self.tools}, {"result": self.devices})

    def test_rejects_failed_call_containing_device_name(self):
        with self.assertRaises(RuntimeError):
            self.inspect({"result": self.tools}, {"result": dict(self.devices, isError=True)})

    def test_requires_the_tool_name_in_the_catalog(self):
        listing = {"result": {"tools": [{"name": "another_tool", "description": "switch_diagnose_port"}]}}
        with self.assertRaises(RuntimeError):
            self.inspect(listing, {"result": self.devices})

    def test_rejects_device_name_in_error_metadata(self):
        with self.assertRaises(RuntimeError):
            self.inspect({"result": self.tools}, {"error": {"message": "lab-switch failed"}})


if __name__ == "__main__":
    unittest.main()
