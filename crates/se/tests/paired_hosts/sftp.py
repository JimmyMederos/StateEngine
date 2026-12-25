#!/usr/bin/env python3
"""Stands in for an OpenSSH batch upload."""
import os
import shlex
import shutil
import sys

for line in sys.stdin:
    _, near, far = shlex.split(line)
    shutil.copyfile(near, os.path.join("@FAR_HOME@", far))
