#!/bin/bash
# Regenerates the golden files next to this script. Needs the .NET SDK and the
# PowerToys reference checkout (see AGENTS.md), whose AuthenticatedStream.cs
# the extractor links to record stream-capture.bin.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f ../../reference/PowerToys/src/modules/MouseWithoutBorders/App/Core/AuthenticatedStream.cs ]; then
  echo "reference/PowerToys is missing. Run: git clone --depth 1 https://github.com/microsoft/PowerToys.git reference/PowerToys" >&2
  exit 1
fi

dotnet run
