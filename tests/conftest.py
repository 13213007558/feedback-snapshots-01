import os
import sys

# Make the repository root importable when tests run from any working dir.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
