"""The record: vocabularies, line validator, file reader and writer.

Imports nothing else from ``vigil`` and never reads the machine (AGENTS.md).
"""

from __future__ import annotations

from vigil.record.validate import validate_line
from vigil.record.vocab import RULE_GROUP_PROGRAMS, VOCABULARIES, in_vocabulary

__all__ = ["RULE_GROUP_PROGRAMS", "VOCABULARIES", "in_vocabulary", "validate_line"]
