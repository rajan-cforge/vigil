"""The record: vocabularies, line validator, file reader and writer.

Imports nothing else from ``vigil`` and never reads the machine (AGENTS.md).
"""

from __future__ import annotations

from vigil.record.read import INVALID, RecordFile, read_record
from vigil.record.rollup import install_widest_in_force, rollup_problems
from vigil.record.validate import validate_line
from vigil.record.vocab import RULE_GROUP_PROGRAMS, VOCABULARIES, in_vocabulary
from vigil.record.write import RecordError, instance_uid, write_record

__all__ = [
    "INVALID",
    "RecordFile",
    "read_record",
    "RULE_GROUP_PROGRAMS",
    "VOCABULARIES",
    "RecordError",
    "in_vocabulary",
    "install_widest_in_force",
    "instance_uid",
    "rollup_problems",
    "validate_line",
    "write_record",
]
