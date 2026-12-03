"""Writes a copy of an OpenAPI spec with a prefix added to every path: prefix_paths.py <in> <out> <prefix>"""
import sys

import yaml

source, target, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
with open(source) as f:
    spec = yaml.load(f, Loader=loader)
spec["paths"] = {prefix + path: item for path, item in spec["paths"].items()}
with open(target, "w") as f:
    yaml.dump(spec, f, Dumper=dumper, sort_keys=False)
