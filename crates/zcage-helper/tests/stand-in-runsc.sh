#!/bin/sh
# Stands in for runsc in runsc.rs, and says how it was started.
echo "arguments: $*"
for fd in 0 1 2; do echo "stream $fd: $(readlink "/proc/$$/fd/$fd" | cut -d: -f1)"; done
echo "folder: $(readlink "/proc/$$/cwd")"
echo "open: $(cd "/proc/$$/fd" && echo *)"
tr '\0' '\n' < "/proc/$$/environ" | sed 's/^/variable: /'
