"""Configuration defaults for the x86-64 ELF (nvdriver) instance.

Set the GHIDRA_MCP_* environment variables to change each value. The control
script ghidra-mcp-nvdriver.ctl sets them.
"""

import os

INSTANCE_NAME = os.environ.get("GHIDRA_MCP_INSTANCE_NAME", "ghidra-mcp-nvdriver")
PROJECT_DIR = os.environ.get("GHIDRA_MCP_PROJECT_DIR", os.path.expanduser("~/ghidra_projects"))
PROJECT_NAME = os.environ.get("GHIDRA_MCP_PROJECT_NAME", "GhidraMCP2")
DEFAULT_PROGRAM_PATH = os.environ.get("GHIDRA_MCP_DEFAULT_PROGRAM", "")
DEFAULT_CATEGORY = os.environ.get("GHIDRA_MCP_DEFAULT_CATEGORY", "Types")
IMPORT_ROOT = os.environ.get("GHIDRA_MCP_IMPORT_ROOT", "")
VBIOS_LAB_DIR = os.environ.get("GHIDRA_MCP_VBIOS_LAB_DIR", "")
NV_INDEX = os.environ.get("GHIDRA_MCP_NV_INDEX", os.path.expanduser("~/.cache/ghidra-mcp-nvdriver/nv-receivers.sqlite"))
NV_SEARCH_INDEX = os.environ.get("GHIDRA_MCP_NV_SEARCH_INDEX", os.path.expanduser("~/.cache/ghidra-mcp-nvdriver/nv-instructions.sqlite"))
PROJECTS_FILE = os.environ.get(
    "GHIDRA_MCP_PROJECTS_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "projects.json"))
