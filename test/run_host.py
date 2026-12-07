"""Compile and run host regressions with pinned ArduinoJson and simulated IR hardware."""

import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
arduino_json = root / ".pio/libdeps/esp32dev/ArduinoJson/src"
if not (arduino_json / "ArduinoJson.h").is_file():
    raise SystemExit("Execute pio run -e esp32dev before running the host tests.")

compiler = os.environ.get("CXX", "g++")
suites = {
    "requests": [f"-I{arduino_json}", str(root / "test/host_regressions.cpp")],
    "transceiver": [
        f"-I{root / 'test/fakes'}",
        str(root / "test/ir_service_regressions.cpp"),
        str(root / "src/ir_service.cpp"),
    ],
}
with tempfile.TemporaryDirectory(prefix="ir-gateway-tests-") as directory:
    for suite, sources in suites.items():
        binary = Path(directory) / (f"{suite}.exe" if os.name == "nt" else suite)
        command = [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", f"-I{root / 'include'}"]
        subprocess.run([*command, *sources, "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
