"""CyberRange Security Review Agent.

A deterministic, human-in-the-loop PR reviewer: runs scanners on the lines a pull
request changes, validates results against code context, maps them to STRIDE and
writes Markdown + JSON reports. It never edits, commits or merges code.
"""
__version__ = "1.0.0"
